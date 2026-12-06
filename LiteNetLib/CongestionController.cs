using System;
using System.Threading;

namespace LiteNetLib
{
    /// <summary>Per-transmission state recorded when a reliable packet is sent (delivery-rate sampling).</summary>
    internal struct CcSendState
    {
        public long Delivered;
        public long DeliveredTime;
        public long FirstSentTime;
        public bool AppLimited;
    }

    /// <summary>
    /// Sender-side congestion control for reliable channels (Moz fork addition).
    /// Purely local: it only changes when this side sends or resends packets, never the wire format,
    /// so it works against unmodified remote peers.
    ///  - RTO from ACK round-trip samples (Karn's rule, RFC 6298) instead of ping RTT, so queueing delay
    ///    no longer triggers spurious resends.
    ///  - RACK-style loss detection: a packet is resent early once a packet sent after it was acknowledged.
    ///  - Per-peer congestion window and pacing. Default is a BBR-style model (bottleneck bandwidth x min RTT),
    ///    which does not collapse on random loss; NetManager.CcModelBased=false selects a Reno-style window.
    /// Units: packets and milliseconds; ticks are DateTime ticks.
    /// </summary>
    internal sealed class CongestionController
    {
        private enum Mode { Startup, Drain, ProbeBw }

        private const double HighGain = 2.885;
        private static readonly double[] CycleGains = { 1.25, 0.75, 1, 1, 1, 1, 1, 1 };
        private const int BwFilterRounds = 10;

        private readonly NetManager _manager;
        private readonly NetPeer _peer;
        private readonly object _lock = new object();

        private int _inFlight;
        private double _cwnd;
        private double _ssthresh = double.MaxValue;

        // RTT
        private double _srtt;
        private double _rttVar;
        private double _latestRtt;
        private bool _hasRttSample;
        private double _minRtt = double.MaxValue;
        private long _minRttStamp;
        private long _lastReductionTicks;
        private long _rackSendTicks;

        // Delivery rate model
        private long _delivered;
        private long _deliveredTime;
        private long _firstSentTime;
        private long _nextRoundDelivered;
        private long _round;
        private long _filterRound;      // bandwidth filter slot index; advances at most every CcMinFilterRoundMs
        private long _filterRoundStamp;
        // Ack-rate snapshots (time, delivered) for low-RTT paths, where a per-packet interval of one RTT is
        // only a couple of ACK ticks long and too noisy for a max filter.
        private readonly long[] _snapTime = new long[128];
        private readonly long[] _snapDelivered = new long[128];
        private int _snapHead;
        private int _snapCount;
        private readonly double[] _bwRing = new double[BwFilterRounds];
        private readonly long[] _bwRingRound = new long[BwFilterRounds];
        private double _btlBw; // packets per ms
        private Mode _mode = Mode.Startup;
        private double _fullBw;
        private int _fullBwCount;
        private int _cycleIndex;
        private long _cycleStamp;
        // Loss bound (policer protection): epoch loss accounting and a delivery-rate cap.
        private long _epochStart;
        private long _epochDelivered;
        private long _epochLost;
        private double _bwHi = double.MaxValue; // packets per ms
        private double _bwHiGrowth;
        private int _lossyEpochs;
        private long _bwHiSetTicks;
        private long _probeBwSince;
        private long _lastBlockedTicks;

        // Pacing
        private double _tickMs = 1;
        private double _paceTokens;
        private long _paceLastTicks;

        public long Retransmits;
        public long FastRetransmits;
        public long TimeoutRetransmits;

        public CongestionController(NetManager manager, NetPeer peer)
        {
            _manager = manager;
            _peer = peer;
            _cwnd = manager.CcInitialWindow;
            _deliveredTime = DateTime.UtcNow.Ticks;
            _cycleIndex = 2 + new Random().Next(CycleGains.Length - 2);
        }

        public int InFlight => Volatile.Read(ref _inFlight);
        public double Cwnd => _cwnd;
        public double SmoothedRtt => _hasRttSample ? _srtt : 0;
        public double MinRtt => _minRtt == double.MaxValue ? 0 : _minRtt;
        public double BottleneckBandwidth => Math.Min(_btlBw, _bwHi);
        public string State => _manager.CcModelBased ? _mode.ToString() : "Reno";
        public long RackSendTicks => Interlocked.Read(ref _rackSendTicks);

        /// <summary>Allowed reordering before a packet is declared lost by RACK, in ticks.</summary>
        public long ReorderWindowTicks
        {
            get
            {
                double ms = _hasRttSample ? Math.Max(2.0, Math.Min(_minRtt, _srtt) / 4.0) : 50.0;
                return (long)(ms * TimeSpan.TicksPerMillisecond);
            }
        }

        private double PacingGain
        {
            get
            {
                switch (_mode)
                {
                    case Mode.Startup: return HighGain;
                    case Mode.Drain: return 1.0 / HighGain;
                    default: return CycleGains[_cycleIndex];
                }
            }
        }

        public bool CanSendNew(long nowTicks)
        {
            lock (_lock)
            {
                if (_inFlight >= (int)_cwnd)
                {
                    _lastBlockedTicks = nowTicks;
                    return false;
                }
                return TakePacingTokenLocked(nowTicks);
            }
        }

        /// <summary>Retransmissions are paced too: after a burst of drops (policer), resending everything in one
        /// tick would hit the same limit again.</summary>
        public bool CanResend(long nowTicks)
        {
            lock (_lock)
                return TakePacingTokenLocked(nowTicks);
        }

        private bool TakePacingTokenLocked(long nowTicks)
        {
            {
                double rate; // packets per ms
                if (_manager.CcModelBased)
                    rate = _btlBw > 0 ? Math.Min(PacingGain * _btlBw, _bwHi) : 0;
                else
                    rate = _manager.CcPacingGain > 0 && _hasRttSample ? _manager.CcPacingGain * _cwnd / Math.Max(1.0, _srtt) : 0;
                if (rate <= 0)
                    return true;

                double elapsedMs = (nowTicks - _paceLastTicks) / (double)TimeSpan.TicksPerMillisecond;
                _paceLastTicks = nowTicks;
                double burst = Math.Max(8.0, rate * Math.Max(_manager.CcPacingBurstMs, 1.5 * _tickMs));
                _paceTokens = Math.Min(burst, _paceTokens + elapsedMs * rate);
                if (_paceTokens < 1.0)
                {
                    _lastBlockedTicks = nowTicks;
                    return false;
                }
                _paceTokens -= 1.0;
                return true;
            }
        }

        public void OnNewPacketSent() => Interlocked.Increment(ref _inFlight);

        /// <summary>Called from the peer update with the real elapsed time, so the pacing burst covers one tick
        /// even where the update loop is coarse (Windows sleep granularity, UpdateTime=50 managers).</summary>
        public void OnTick(int deltaTimeMs)
        {
            if (deltaTimeMs > 0 && deltaTimeMs < 1000)
                _tickMs = 0.9 * _tickMs + 0.1 * deltaTimeMs;
        }

        public CcSendState GetSendState(long nowTicks)
        {
            lock (_lock)
            {
                if (_inFlight <= 1)
                {
                    // Restarting from idle: the delivery clock restarts with this flight.
                    _firstSentTime = nowTicks;
                    _deliveredTime = nowTicks;
                }
                double srttTicks = (_hasRttSample ? _srtt : 100) * TimeSpan.TicksPerMillisecond;
                return new CcSendState
                {
                    Delivered = _delivered,
                    DeliveredTime = _deliveredTime,
                    FirstSentTime = _firstSentTime,
                    AppLimited = nowTicks - _lastBlockedTicks > srttTicks
                };
            }
        }

        /// <summary>Resend delay in milliseconds for a packet that was already sent `retries` + 1 times.</summary>
        public double ResendDelay(int retries)
        {
            double rto;
            if (!_hasRttSample)
                rto = Math.Max(_peer.ResendDelay, _manager.CcInitialRto);
            else
                // 1.5x the latest sample keeps the RTO ahead of a queue that is still growing (the smoothed RTT lags).
                rto = Math.Max(_srtt + Math.Max(4.0 * _rttVar, 10.0), 1.5 * _latestRtt);
            rto = Math.Max(rto, _manager.CcMinRto);
            if (retries > 0)
                rto *= 1 << Math.Min(retries, 4);
            return Math.Min(rto, _manager.CcMaxRto);
        }

        public void OnAcked(long sendTicks, int retries, in CcSendState st, long nowTicks)
        {
            Interlocked.Decrement(ref _inFlight);
            // Only unambiguous (never retransmitted) packets advance RACK; otherwise an ACK for the original
            // transmission would carry the retransmission's timestamp and declare everything older lost.
            long rack = retries == 0 ? Interlocked.Read(ref _rackSendTicks) : long.MaxValue;
            while (sendTicks > rack)
            {
                long prev = Interlocked.CompareExchange(ref _rackSendTicks, sendTicks, rack);
                if (prev == rack) break;
                rack = prev;
            }

            lock (_lock)
            {
                bool rttSample = false;
                double sample = 0;
                if (retries == 0)
                {
                    sample = (nowTicks - sendTicks) / (double)TimeSpan.TicksPerMillisecond;
                    if (sample >= 0)
                    {
                        rttSample = true;
                        _latestRtt = sample;
                        if (!_hasRttSample)
                        {
                            _srtt = sample;
                            _rttVar = sample / 2;
                            _hasRttSample = true;
                        }
                        else
                        {
                            _rttVar = 0.75 * _rttVar + 0.25 * Math.Abs(_srtt - sample);
                            _srtt = 0.875 * _srtt + 0.125 * sample;
                        }
                        if (sample <= _minRtt || nowTicks - _minRttStamp > 10 * TimeSpan.TicksPerSecond)
                        {
                            _minRtt = sample;
                            _minRttStamp = nowTicks;
                        }
                    }
                }

                if (_manager.CcModelBased)
                {
                    OnAckedModel(sendTicks, st, nowTicks);
                    return;
                }

                double thr = _manager.CcDelayThresholdMs;
                if (rttSample && thr > 0 && sample - _minRtt > Math.Max(thr, _minRtt * _manager.CcDelayThresholdFraction))
                {
                    ReduceLocked(nowTicks, _manager.CcDelayBeta);
                    return;
                }
                if (_cwnd < _ssthresh)
                    _cwnd += 1.0;
                else
                    _cwnd += 1.0 / _cwnd;
                if (_cwnd > _manager.CcMaxWindow)
                    _cwnd = _manager.CcMaxWindow;
            }
        }

        private void OnAckedModel(long sendTicks, in CcSendState st, long nowTicks)
        {
            _delivered++;
            _epochDelivered++;
            _deliveredTime = nowTicks;
            _firstSentTime = sendTicks;

            bool roundStart = false;
            if (st.Delivered >= _nextRoundDelivered)
            {
                _nextRoundDelivered = _delivered;
                _round++;
                roundStart = true;
                if (nowTicks - _filterRoundStamp >= _manager.CcMinFilterRoundMs * TimeSpan.TicksPerMillisecond)
                {
                    _filterRound++;
                    _filterRoundStamp = nowTicks;
                }
            }

            // Delivery rate sample (packets/ms) over the interval this packet was in flight.
            double sendElapsed = (sendTicks - st.FirstSentTime) / (double)TimeSpan.TicksPerMillisecond;
            double ackElapsed = (nowTicks - st.DeliveredTime) / (double)TimeSpan.TicksPerMillisecond;
            double interval = Math.Max(sendElapsed, ackElapsed);
            double minRateInterval = _manager.CcMinRateIntervalMs;
            if (_hasRttSample && _minRtt >= minRateInterval)
            {
                if (interval >= _minRtt * 0.5)
                {
                    double rate = (_delivered - st.Delivered) / interval;
                    if (!st.AppLimited || rate > _btlBw)
                        UpdateBwFilter(rate);
                }
            }
            else if (_hasRttSample)
            {
                // ACK compression (receiver stalls, then acks a burst) inflates the ack rate; the per-packet sample is
                // bounded by the send rate (interval >= send elapsed), so take the smaller of the two.
                double rate = AckRate(nowTicks, minRateInterval);
                if (interval > 0)
                    rate = Math.Min(rate, (_delivered - st.Delivered) / interval);
                if (rate > 0 && (!st.AppLimited || rate > _btlBw))
                    UpdateBwFilter(rate);
            }

            UpdateLossEpoch(nowTicks);

            if (roundStart)
            {
                if (_mode == Mode.Startup)
                {
                    if (_btlBw >= _fullBw * 1.25)
                    {
                        _fullBw = _btlBw;
                        _fullBwCount = 0;
                    }
                    else if (!st.AppLimited)
                    {
                        _fullBwCount++;
                    }
                    if (_fullBwCount >= 3)
                        _mode = Mode.Drain;
                }
            }

            // RTT floor: on very short paths, ACK-tick jitter is a large share of the RTT.
            double bdp = EffectiveBw * Math.Max(_minRtt == double.MaxValue ? 100 : _minRtt, _manager.CcMinBdpMs);
            if (_mode == Mode.Drain && _inFlight <= bdp)
            {
                _mode = Mode.ProbeBw;
                _cycleStamp = nowTicks;
                _probeBwSince = nowTicks;
            }
            if (_mode == Mode.ProbeBw && nowTicks - _cycleStamp > _minRtt * TimeSpan.TicksPerMillisecond)
            {
                _cycleIndex = (_cycleIndex + 1) % CycleGains.Length;
                _cycleStamp = nowTicks;
            }

            if (_btlBw > 0)
            {
                double gain = _mode == Mode.ProbeBw ? _manager.CcCwndGain : HighGain;
                double target = Math.Max(_manager.CcMinWindow, gain * bdp + _manager.CcAckAggregationPackets);
                if (_mode == Mode.Startup)
                    _cwnd = Math.Min(Math.Max(_cwnd, target), _cwnd + 1); // grow by acked count, at most target
                else
                    _cwnd = _cwnd < target ? Math.Min(target, _cwnd + 1) : target;
            }
            else
            {
                _cwnd += 1;
            }
            if (_cwnd > _manager.CcMaxWindow)
                _cwnd = _manager.CcMaxWindow;
        }

        private double EffectiveBw => Math.Min(_btlBw, _bwHi);

        /// <summary>Delivered packets per ms over the last `windowMs` of ACK arrivals (0 if not enough history).</summary>
        private double AckRate(long nowTicks, double windowMs)
        {
            int last = (_snapHead - 1 + _snapTime.Length) % _snapTime.Length;
            if (_snapCount == 0 || nowTicks - _snapTime[last] >= TimeSpan.TicksPerMillisecond / 2)
            {
                _snapTime[_snapHead] = nowTicks;
                _snapDelivered[_snapHead] = _delivered;
                _snapHead = (_snapHead + 1) % _snapTime.Length;
                if (_snapCount < _snapTime.Length) _snapCount++;
            }
            long windowTicks = (long)(windowMs * TimeSpan.TicksPerMillisecond);
            // Newest snapshot at least windowMs old.
            for (int i = 1; i <= _snapCount; i++)
            {
                int idx = (_snapHead - i + _snapTime.Length) % _snapTime.Length;
                long age = nowTicks - _snapTime[idx];
                if (age >= windowTicks)
                {
                    if (age > 4 * windowTicks)
                        return 0; // gap in ACKs (idle): no meaningful sample
                    return (_delivered - _snapDelivered[idx]) / (age / (double)TimeSpan.TicksPerMillisecond);
                }
            }
            return 0;
        }

        /// <summary>
        /// Loss bound against policers and shallow drop-tail queues: delivery-rate samples taken while a token
        /// bucket is full overestimate the bottleneck, so a pure BBR model keeps sending above the policed rate and
        /// loses a large share of it. When an epoch (max(srtt, CcLossEpochMs)) loses more than CcLossThreshold, the
        /// pacing rate is capped at the rate actually delivered in that epoch; the cap then relaxes by
        /// CcBwHiGrowthPerSecond while loss stays low. Random loss below the threshold never engages it.
        /// Returns true when the bound was (re)applied.
        /// </summary>
        private bool UpdateLossEpoch(long nowTicks)
        {
            if (_epochStart == 0)
            {
                _epochStart = nowTicks;
                return false;
            }
            double durMs = (nowTicks - _epochStart) / (double)TimeSpan.TicksPerMillisecond;
            if (durMs < Math.Max(_hasRttSample ? _srtt : 100, _manager.CcLossEpochMs))
                return false;

            long delivered = _epochDelivered, lost = _epochLost;
            _epochStart = nowTicks;
            _epochDelivered = 0;
            _epochLost = 0;
            // Only in steady state: startup overshoot and drain losses come with a still-ramping (or deliberately
            // reduced) delivery rate that says nothing about the bottleneck.
            // Losses surface up to one RTO after the packet was sent, so startup-overshoot drops keep arriving for
            // a while after ProbeBw begins; wait that out, and require two lossy epochs in a row.
            double srtt = _hasRttSample ? _srtt : 100;
            double lossRate = (double)lost / Math.Max(1, delivered + lost);
            bool lossy = lost >= _manager.CcLossMinPackets && lossRate > _manager.CcLossThreshold;
            if (_mode == Mode.Startup && lost >= 32 && lossRate > _manager.CcStartupLossExit)
            {
                // Overflow: the bottleneck is saturated, so this epoch's delivery rate is a fair cap. Without it a
                // large policer burst allowance leaves the model several times above the policed rate.
                _mode = Mode.Drain;
                _lossyEpochs = 0;
                _bwHi = Math.Max(delivered / durMs, 0.05);
                // Rough (taken while ramping): no hold, start probing up at once.
                _bwHiGrowth = _manager.CcBwHiGrowthPerEpoch;
                _bwHiSetTicks = 0;
                return true;
            }
            bool steady = _mode == Mode.ProbeBw &&
                          nowTicks - _probeBwSince > (2 * srtt + ResendDelay(0)) * TimeSpan.TicksPerMillisecond;
            _lossyEpochs = steady && lossy ? _lossyEpochs + 1 : 0;
            if (_lossyEpochs >= 2 || (steady && lossy && lossRate > 0.3))
            {
                // An epoch that spans a loss stall delivers little, so one step may at most halve the estimate;
                // a real policer still converges within a few epochs.
                double rate = Math.Max(delivered / durMs, 0.5 * EffectiveBw);
                _bwHi = Math.Max(rate, 0.05);
                _bwHiGrowth = 0.02;
                _bwHiSetTicks = nowTicks;
                _lossyEpochs = 0;
                return true;
            }
            if (_bwHi != double.MaxValue && lossRate < _manager.CcLossThreshold / 2 &&
                nowTicks - _bwHiSetTicks > _manager.CcBwHiHoldMs * TimeSpan.TicksPerMillisecond)
            {
                // Exponential recovery: +2%, +4%, +8% ... per clean epoch, at most CcBwHiGrowthPerEpoch.
                _bwHi *= 1 + _bwHiGrowth;
                _bwHiGrowth = Math.Min(_bwHiGrowth * 2, _manager.CcBwHiGrowthPerEpoch);
                if (_bwHi > 2 * _btlBw)
                    _bwHi = double.MaxValue;
            }
            return false;
        }

        private void UpdateBwFilter(double rate)
        {
            int slot = (int)(_filterRound % BwFilterRounds);
            if (_bwRingRound[slot] != _filterRound)
            {
                _bwRingRound[slot] = _filterRound;
                _bwRing[slot] = rate;
            }
            else if (rate > _bwRing[slot])
            {
                _bwRing[slot] = rate;
            }
            double max = 0;
            for (int i = 0; i < BwFilterRounds; i++)
                if (_filterRound - _bwRingRound[i] < BwFilterRounds && _bwRing[i] > max)
                    max = _bwRing[i];
            _btlBw = max;
        }

        public void OnResend(long nowTicks, bool fast)
        {
            Interlocked.Increment(ref Retransmits);
            if (fast) Interlocked.Increment(ref FastRetransmits);
            else Interlocked.Increment(ref TimeoutRetransmits);
            lock (_lock)
            {
                // Only RACK losses (a later-sent packet was delivered) are congestion evidence; a timer resend may
                // be spurious (delay spike, lost ACKs).
                if (fast)
                    _epochLost++;
                if (!_manager.CcModelBased)
                    ReduceLocked(nowTicks, _manager.CcLossBeta);
            }
        }

        private void ReduceLocked(long nowTicks, double beta)
        {
            // At most one reduction per smoothed RTT.
            double rttMs = _hasRttSample ? _srtt : Math.Max(_peer.ResendDelay, 100);
            if (nowTicks - _lastReductionTicks < rttMs * TimeSpan.TicksPerMillisecond)
                return;
            _lastReductionTicks = nowTicks;
            _cwnd = Math.Max(_manager.CcMinWindow, _cwnd * beta);
            _ssthresh = _cwnd;
        }
    }
}
