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
        private double _rtoTokens;
        private long _rtoEpochTicks;
        // Reorder-tolerant paths: the largest reordering seen recently (a never-resent packet ACKed after a packet sent
        // later than it), in ticks, and when it was last raised.
        private long _reorderSeenTicks;
        private long _reorderSeenStamp;
        private const double TolerantBaseReorderMs = 5.0;
        private const double TolerantMaxReorderMs = 300.0;
        private const long ReorderDecayTicks = 5 * TimeSpan.TicksPerSecond;

        // Delivery rate model
        private long _delivered;
        private long _deliveredTime;
        private long _firstSentTime;
        private long _nextRoundDelivered;
        private long _round;
        private long _roundStamp;
        // High-jitter paths: recent maximum RTT sample, decaying with a 20 s time constant. SRTT there is biased low:
        // the ACK for a packet rides the first of several ACK packets to arrive (the luckiest one), and slow packets
        // are resent before their ACK comes, which drops their sample (Karn). A plain windowed max forgot the path
        // during quiet spells (a few near-zero samples while the transfer ran the other way), and the next transfer
        // then left Startup within milliseconds.
        private double _rttHi;
        private long _rttHiStamp;
        private const double RttHiDecayMs = 20000;
        private double RttHi => _rttHi;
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
        private long _drainSince;
        private const double MinDrainLimitMs = 200;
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

        /// <summary>High-jitter head-of-line rescue: resend a window-blocking packet after this long (ticks).</summary>
        public long HolRescueTicks
        {
            get
            {
                lock (_lock)
                    return _hasRttSample ? (long)(Math.Max(ModelRtt, 50.0) * TimeSpan.TicksPerMillisecond) : 0;
            }
        }

        /// <summary>Allowed reordering before a packet is declared lost by RACK, in ticks.</summary>
        public long ReorderWindowTicks
        {
            get
            {
                double ms = _hasRttSample ? Math.Max(2.0, Math.Min(_minRtt, _srtt) / 4.0) : 50.0;
                long ticks = (long)(ms * TimeSpan.TicksPerMillisecond);
                if (_peer.ReorderTolerantPath || HighJitter)
                {
                    // Striped stream routes reorder by however long one TCP connection stalls (its own retransmit
                    // through a policer can take 200 ms+), while losses there happen only on the loopback hops.
                    // A fixed window either resends ~7% of a policed upload or leaves loopback drops to the RTO and
                    // stalls downloads on a full LiteNet window, so the window follows the reordering seen (RFC 8985).
                    long seen = Interlocked.Read(ref _reorderSeenTicks) * 5 / 4;
                    ticks = Math.Max(ticks, (long)(TolerantBaseReorderMs * TimeSpan.TicksPerMillisecond));
                    // High jitter: packets overtake each other by up to the RTT spread, so allow up to one RTO; a shorter
                    // window resent ~28% of a 1000 ms +-500 ms download, and every resend also lost its RTT sample
                    // (Karn), biasing SRTT towards the lucky fast packets.
                    double maxMs = HighJitter
                        ? Math.Max(TolerantMaxReorderMs, Math.Max(_srtt + 4.0 * _rttVar, RttHi))
                        : OnOutboundPath ? Math.Max(TolerantMaxReorderMs, 2.0 * _srtt) : TolerantMaxReorderMs;
                    ticks = Math.Max(ticks, Math.Min(seen, (long)(maxMs * TimeSpan.TicksPerMillisecond)));
                    // A packet declared lost too early is resent, and the ACK for it no longer counts as reordering
                    // (it is ambiguous), so on a jittery path the window could never learn: start from the RTT spread.
                    if (HighJitter && _hasRttSample)
                        ticks = Math.Max(ticks, (long)(Math.Min(4.0 * _rttVar, maxMs) * TimeSpan.TicksPerMillisecond));
                }
                return ticks;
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

        /// <summary>The packets leave through the manager's outbound path, which does the congestion control.</summary>
        public bool OnOutboundPath => _manager.OutboundPathActive;

        /// <summary>The jitter-tolerant model is for UDP; on an outbound path the RTT contains that path's own queue.</summary>
        public bool HighJitter => _peer.HighJitterPath && _overtaking && !OnOutboundPath;

        // The high-jitter mode is right only where packets overtake each other. A loaded mobile or Wi-Fi link also shows
        // large RTT changes, but in order: that is its queue, and a window sized with it only grows the queue until it
        // overflows (24-45% of a cellular download was resent, and transfers over a shallow buffer died). So the mode starts
        // engaged (a wrong first RTT sample cannot be recovered from otherwise), leaves after OrderedWindowsToLeave judged
        // windows in order, and returns with the first one that is not.
        private const int JudgedAcks = 128;
        private const double OvertakingShare = 0.10;
        private const int OrderedWindowsToLeave = 2;
        private const double OvertakenMs = 10;
        private volatile bool _overtaking = true;
        private int _judgedAcks;
        private int _overtakenAcks;
        private int _orderedWindows;

        /// <summary>Whether this ACK shows that later packets had arrived well before; called with the lock held.</summary>
        private void JudgeOrderLocked(long lateTicks)
        {
            if (lateTicks > Math.Max(OvertakenMs, _minRtt == double.MaxValue ? 0 : _minRtt / 8) * TimeSpan.TicksPerMillisecond)
                _overtakenAcks++;
            if (++_judgedAcks < JudgedAcks)
                return;
            bool overtaking = _overtakenAcks > OvertakingShare * _judgedAcks;
            _judgedAcks = 0;
            _overtakenAcks = 0;
            if (overtaking)
            {
                _orderedWindows = 0;
                if (!_overtaking)
                {
                    _overtaking = true;
                    if (_peer.HighJitterPath)
                        RestartModelLocked();
                }
            }
            else if (_overtaking && ++_orderedWindows >= OrderedWindowsToLeave)
            {
                _overtaking = false;
                if (_peer.HighJitterPath)
                    RestartModelLocked();
            }
        }

        /// <summary>The bandwidth was measured with the other mode's window; find it again.</summary>
        private void RestartModelLocked()
        {
            _mode = Mode.Startup;
            _fullBw = 0;
            _fullBwCount = 0;
        }

        public bool CanSendNew(long nowTicks)
        {
            INetOutboundPath path = _manager.OutboundPath;
            if (path != null && path.IsActive)
                return path.HasRoom;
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
            INetOutboundPath path = _manager.OutboundPath;
            if (path != null && path.IsActive)
                return path.HasRoom;
            lock (_lock)
                return TakePacingTokenLocked(nowTicks);
        }

        private bool TakePacingTokenLocked(long nowTicks)
        {
            double rate = PacingRateLocked();
            if (rate <= 0)
                return true;
            RefillPacingLocked(nowTicks, rate, false);
            if (_paceTokens < 1.0)
            {
                _lastBlockedTicks = nowTicks;
                return false;
            }
            _paceTokens -= 1.0;
            return true;
        }

        /// <summary>Packets per ms, or 0 while nothing has been measured yet.</summary>
        private double PacingRateLocked()
        {
            if (_manager.CcModelBased)
                return _btlBw > 0 ? Math.Min(PacingGain * _btlBw, _bwHi) : 0;
            return _manager.CcPacingGain > 0 && _hasRttSample ? _manager.CcPacingGain * _cwnd / Math.Max(1.0, _srtt) : 0;
        }

        /// <summary>
        /// Adds the credit for the time since the last refill. OnTick refills on every tick, busy or idle, so a long gap
        /// means this process was not running (stolen CPU on a shared host, a suspended or overloaded machine), never
        /// that it had nothing to send. That time is credited up to CcPacingCatchUpMs: discarding it kept the rate below
        /// the estimate, the lower delivery rate became the next estimate, and a path that carries 170 Mbit/s ended at 1.
        /// </summary>
        private void RefillPacingLocked(long nowTicks, double rate, bool tick)
        {
            double elapsedMs = Math.Max(0, (nowTicks - _paceLastTicks) / (double)TimeSpan.TicksPerMillisecond);
            _paceLastTicks = nowTicks;
            double burst = Math.Max(8.0, rate * Math.Max(_manager.CcPacingBurstMs, 1.5 * _tickMs));
            double limit = Math.Max(burst, rate * Math.Min(elapsedMs, _manager.CcPacingCatchUpMs));
            // Within a tick, credit from a late one stays until it is used; the next tick takes back what is left over.
            if (tick || _paceTokens < limit)
                _paceTokens = Math.Min(limit, _paceTokens + elapsedMs * rate);
        }

        public void OnNewPacketSent() => Interlocked.Increment(ref _inFlight);

        /// <summary>Called from the peer update with the real elapsed time, so the pacing burst covers one tick
        /// even where the update loop is coarse (Windows sleep granularity, UpdateTime=50 managers).</summary>
        public void OnTick(int deltaTimeMs)
        {
            if (deltaTimeMs > 0 && deltaTimeMs < 1000)
                _tickMs = 0.9 * _tickMs + 0.1 * deltaTimeMs;
            lock (_lock)
            {
                double rate = PacingRateLocked();
                if (rate > 0)
                    RefillPacingLocked(DateTime.UtcNow.Ticks, rate, true);
            }
            // Halve the remembered reordering after a quiet period, so a past stall does not slow loss recovery forever.
            long seen = Interlocked.Read(ref _reorderSeenTicks);
            if (seen != 0)
            {
                long now = DateTime.UtcNow.Ticks;
                if (now - Interlocked.Read(ref _reorderSeenStamp) > ReorderDecayTicks)
                {
                    Interlocked.Exchange(ref _reorderSeenStamp, now);
                    Interlocked.CompareExchange(ref _reorderSeenTicks, seen / 2, seen);
                }
            }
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

        /// <summary>
        /// Reorder-tolerant paths ride TCP, which repairs loss itself: a timeout there means a connection is stalled
        /// (cold after idle, waiting on TCP's own retransmit timer), not that the packets were lost. Resending the whole
        /// timed-out window only queued more copies behind the same connections (MPRoam after idle: the full 455-packet
        /// window every backed-off RTO, 3-7 s without an ACK). So, like TCP after an RTO, timeout resends get a small
        /// budget per RTO period (oldest packets first) that ACKs refill. RACK resends are not limited.
        /// </summary>
        public bool CanTimeoutResend(long nowTicks)
        {
            int burst = _manager.CcStreamRtoBurst;
            if (!_peer.ReorderTolerantPath || burst <= 0)
                return true;
            lock (_lock)
            {
                if (nowTicks - _rtoEpochTicks >= ResendDelay(0) * TimeSpan.TicksPerMillisecond)
                {
                    _rtoEpochTicks = nowTicks;
                    _rtoTokens = Math.Max(_rtoTokens, burst);
                }
                if (_rtoTokens < 1)
                    return false;
                _rtoTokens -= 1;
                return true;
            }
        }

        private long _pathChangedTicks; // when
        private long _pathChangeTicks;  // minus one resend delay
        /// <summary>Packets last sent before this moment are due, however long their resend delay has become.</summary>
        public long DueBeforeTicks => Interlocked.Read(ref _pathChangeTicks);

        /// <summary>See <see cref="NetPeer.NotePathChange"/>. What was sent within one normal delay may still be acknowledged.</summary>
        public void NotePathChange(long nowTicks)
        {
            Interlocked.Exchange(ref _pathChangeTicks, nowTicks - (long)(ResendDelay(0) * TimeSpan.TicksPerMillisecond));
            lock (_lock)
            {
                // What was lost or late because of the outage says nothing about the bandwidth. Counted as an overflow during
                // Startup, 40 packets lost in 5 s of outage capped an upload at 0.1 Mbit/s, and it took 5 s to grow back.
                _pathChangedTicks = nowTicks;
                _deliveredTime = nowTicks;
                _firstSentTime = nowTicks;
                _epochStart = nowTicks;
                _epochDelivered = 0;
                _epochLost = 0;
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
            // On a reorder-tolerant path (striped TCP/WebSocket routes) nothing is lost in transit: a packet that has
            // not been ACKed yet is queued behind others on a busy connection. An RTO below that queueing delay resent
            // ~20% of a policed upload and, by freeing congestion-window room, queued even more (MPRoam, mirai -> oracle).
            if (_peer.ReorderTolerantPath)
                rto = Math.Max(rto, Math.Max(_manager.CcReorderTolerantMinRto, 3.0 * _srtt));
            // High jitter: an RTO from the (low-biased) SRTT resent ~24% of a 300 ms +-100 ms download spuriously, and
            // those resends ate the paced budget, so the delivery-rate estimate shrank with them. Wait for the slowest
            // recent packet instead; real loss then takes about one worst-case RTT to repair, like stock LiteNet.
            if (HighJitter)
            {
                rto = Math.Max(rto, 1.25 * RttHi);
                // Never below stock LiteNet's ping-based delay: pings are not subject to Karn's rule, so this holds
                // even when every data packet is resent before its ACK and no data RTT sample can be taken.
                rto = Math.Max(rto, _peer.ResendDelay);
            }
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
            long rackBefore = rack;
            if (retries == 0 && sendTicks < rack && (_peer.ReorderTolerantPath || HighJitter))
            {
                long reorder = rack - sendTicks;
                long seen = Interlocked.Read(ref _reorderSeenTicks);
                while (reorder > seen)
                {
                    long prev = Interlocked.CompareExchange(ref _reorderSeenTicks, reorder, seen);
                    if (prev == seen)
                    {
                        Interlocked.Exchange(ref _reorderSeenStamp, nowTicks);
                        break;
                    }
                    seen = prev;
                }
            }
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
                if (retries > 0 && HighJitter)
                {
                    // Ambiguous ACK (Karn): whichever copy it answers, the RTT was at least the time since the last
                    // copy was sent. Without this a lucky first sample (1.6 ms on a 2000 ms path) kept the RTO so short
                    // that every packet was resent before its ACK, and no valid sample ever came.
                    double lower = (nowTicks - sendTicks) / (double)TimeSpan.TicksPerMillisecond;
                    if (lower > _rttHi)
                    {
                        _rttHi = lower;
                        _rttHiStamp = nowTicks;
                    }
                }
                if (_peer.ReorderTolerantPath && _rtoTokens < _manager.CcStreamRtoBurst)
                    _rtoTokens = Math.Min(_manager.CcStreamRtoBurst, _rtoTokens + 2);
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
                        double sinceMs = (nowTicks - _rttHiStamp) / (double)TimeSpan.TicksPerMillisecond;
                        _rttHiStamp = nowTicks;
                        _rttHi = Math.Max(sample, _rttHi * Math.Exp(-Math.Max(0, sinceMs) / RttHiDecayMs));
                        if (sample <= _minRtt || nowTicks - _minRttStamp > 10 * TimeSpan.TicksPerSecond)
                        {
                            _minRtt = sample;
                            _minRttStamp = nowTicks;
                        }
                    }
                }

                if (retries == 0 && !OnOutboundPath)
                    JudgeOrderLocked(rackBefore - sendTicks);

                if (OnOutboundPath)
                {
                    // The model describes the UDP path; keep what it knew for the return to it.
                    _delivered++;
                    _deliveredTime = nowTicks;
                    _firstSentTime = sendTicks;
                    return;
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
            // A round ends when a packet sent after it began is ACKed. With heavy jitter a lucky packet does that within
            // milliseconds, so Startup saw its three "rounds" without growth in under a second and exited at a fraction
            // of the link rate; there a round also lasts at least the model RTT.
            if (st.Delivered >= _nextRoundDelivered &&
                (!HighJitter || nowTicks - _roundStamp >= Math.Max(ModelRtt, RttHi) * TimeSpan.TicksPerMillisecond))
            {
                _roundStamp = nowTicks;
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
            double modelRtt = ModelRtt;
            if (st.DeliveredTime < _pathChangedTicks)
            {
                // Its interval contains an outage.
            }
            else if (_hasRttSample && modelRtt >= minRateInterval)
            {
                if (interval >= modelRtt * 0.5)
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
            // On mobile and Wi-Fi links the minimum is a lucky packet too (cellular: 20 ms, typically 35-50 ms), and a window
            // sized with it was always full: each bandwidth sample then came out a little lower than the last, down to half
            // of the link rate. Pacing still holds the rate, so on a steady path the larger window is not used.
            double windowRtt = Math.Max(Math.Max(modelRtt, _manager.CcMinBdpMs),
                Math.Min(_manager.CcShortRttWindowMs, 2.5 * modelRtt));
            double bdp = EffectiveBw * windowRtt;
            if (_mode != Mode.Drain)
                _drainSince = nowTicks;
            // Drain sends at a third of the bandwidth, so its own samples lower the estimate it is waiting to reach. With
            // lost packets in flight it never got there and the transfer died (seen at 0 Mbit/s for good): limit its time.
            double maxDrainMs = Math.Max(MinDrainLimitMs, 4.0 * Math.Max(modelRtt, _hasRttSample ? _srtt : 0));
            if (_mode == Mode.Drain && (_inFlight <= bdp || nowTicks - _drainSince > maxDrainMs * TimeSpan.TicksPerMillisecond))
            {
                _mode = Mode.ProbeBw;
                _cycleStamp = nowTicks;
                _probeBwSince = nowTicks;
            }
            if (_mode == Mode.ProbeBw && nowTicks - _cycleStamp > modelRtt * TimeSpan.TicksPerMillisecond)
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

        /// <summary>
        /// RTT the model sizes the window and samples delivery rate with: the minimum RTT, or on a high-jitter path
        /// the smoothed RTT (the minimum there is a lucky outlier, and a window of bandwidth x outlier starves the
        /// link: the delivery rate then measures that tiny window and the estimate shrinks further).
        /// </summary>
        private double ModelRtt
        {
            get
            {
                double min = _minRtt == double.MaxValue ? 100 : _minRtt;
                if (!HighJitter || !_hasRttSample)
                    return min;
                // Slow packets hold window room for up to the RTT spread: SRTT plus two deviations, and at least half
                // the slowest recent sample (SRTT itself is biased low, see _rttHi).
                return Math.Max(min, Math.Max(_srtt + 2.0 * _rttVar, 0.5 * RttHi));
            }
        }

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

        /// <param name="sentTicks">When the copy that is replaced now was sent.</param>
        public void OnResend(long nowTicks, long sentTicks, bool fast)
        {
            Interlocked.Increment(ref Retransmits);
            if (fast) Interlocked.Increment(ref FastRetransmits);
            else Interlocked.Increment(ref TimeoutRetransmits);
            lock (_lock)
            {
                // Only RACK losses (a later-sent packet was delivered) are congestion evidence; a timer resend may
                // be spurious (delay spike, lost ACKs).
                if (fast && sentTicks >= _pathChangedTicks && !_peer.ReorderTolerantPath && !HighJitter)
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
