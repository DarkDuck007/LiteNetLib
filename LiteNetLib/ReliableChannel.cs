using System;

namespace LiteNetLib
{
    internal sealed class ReliableChannel : BaseChannel
    {
        private struct PendingPacket
        {
            private NetPacket _packet;
            private long _timeStamp;
            private bool _isSent;
            private int _retries;
            private CcSendState _ccState;
            private OutboundTicket _ticket;
            private long _deliveredSeen;
            private const long AckGraceTicks = 150 * TimeSpan.TicksPerMillisecond;

            /// <summary>
            /// What the outbound route knows about this packet: true = lost, false = on its way or just arrived,
            /// null = unknown (UDP, or the route is stuck), so the timers decide.
            /// </summary>
            private bool? LostOnRoute(long currentTime, CongestionController cc)
            {
                INetOutboundRoute route = _ticket?.Route;
                if (route == null)
                    return null;
                if (_deliveredSeen != 0 || route.HasDelivered(_ticket.Position))
                {
                    // Arrived at the other end, but its LiteNet may still have dropped it (full loopback socket buffer).
                    if (_deliveredSeen == 0)
                        _deliveredSeen = currentTime;
                    return currentTime - _deliveredSeen > Math.Max(AckGraceTicks, (long)(cc.SmoothedRtt * TimeSpan.TicksPerMillisecond));
                }
                if (route.IsClosed)
                    return true;
                return route.IsStuck ? null : (bool?)false;
            }

            public override string ToString()
            {
                return _packet == null ? "Empty" : _packet.Sequence.ToString();
            }

            public void Init(NetPacket packet)
            {
                _packet = packet;
                _isSent = false;
                _retries = 0;
            }

            //Returns true if there is a pending packet inside
            public bool TrySend(long currentTime, NetPeer peer, long rescueTicks = 0)
            {
                if (_packet == null)
                    return false;

                var cc = peer.Congestion;
                bool fast = false, due = false;
                if (_isSent) //check send time
                {
                    double packetHoldTime = currentTime - _timeStamp;
                    if (cc == null)
                    {
                        double resendDelay = peer.ResendDelay * TimeSpan.TicksPerMillisecond;
                        if (packetHoldTime < resendDelay)
                            return true;
                    }
                    else
                    {
                        bool? lost = LostOnRoute(currentTime, cc);
                        if (lost == false)
                            return true;
                        double resendDelay = cc.ResendDelay(_retries) * TimeSpan.TicksPerMillisecond;
                        if (lost == true)
                        {
                            fast = true;
                        }
                        else if (_timeStamp < cc.DueBeforeTicks)
                        {
                            due = true;
                        }
                        else if (packetHoldTime < resendDelay)
                        {
                            // RACK: a packet sent after this one (plus reordering slack) was already acknowledged.
                            // Head-of-line rescue (rescueTicks > 0): see SendNextPackets.
                            bool rackLost = peer.NetManager.CcRack && _timeStamp + cc.ReorderWindowTicks < cc.RackSendTicks;
                            bool rescue = rescueTicks > 0 && packetHoldTime >= rescueTicks;
                            if (!rackLost && !rescue)
                                return true;
                            fast = true;
                        }
                    }
                    if (cc != null && !fast && !cc.CanTimeoutResend(currentTime))
                        return true; // reorder-tolerant path: timeout resends are budgeted
                    if (cc != null && !cc.CanResend(currentTime))
                        return true; // paced: try again next update
                    NetDebug.Write($"[RC]Resend: {packetHoldTime}");
                    // Failed attempts before the path changed say nothing about it as it is now.
                    _retries = due ? 1 : _retries + 1;
                    cc?.OnResend(currentTime, _timeStamp, fast);
                }
                if (cc != null)
                    _ccState = cc.GetSendState(currentTime);
                _timeStamp = currentTime;
                _isSent = true;
                _deliveredSeen = 0;
                _ticket = peer.SendUserData(_packet);
                return true;
            }

            public bool Clear(NetPeer peer, long currentTime)
            {
                if (_packet != null)
                {
                    peer.Congestion?.OnAcked(_timeStamp, _retries, _ccState, currentTime);
                    peer.RecycleAndDeliver(_packet);
                    _packet = null;
                    _ticket = null;
                    return true;
                }
                return false;
            }
        }

        private readonly NetPacket _outgoingAcks;            //for send acks
        private readonly PendingPacket[] _pendingPackets;    //for unacked packets and duplicates
        private readonly NetPacket[] _receivedPackets;       //for order
        private readonly bool[] _earlyReceived;              //for unordered

        private int _localSeqence;
        private int _remoteSequence;
        private int _localWindowStart;
        private int _remoteWindowStart;

        private bool _mustSendAcks;
        private long _lastAckTicks;

        private readonly DeliveryMethod _deliveryMethod;
        private readonly bool _ordered;
        private readonly int _windowSize;
        private const int BitsInByte = 8;
        private readonly byte _id;

        public ReliableChannel(NetPeer peer, bool ordered, byte id) : base(peer)
        {
            _id = id;
            _windowSize = NetConstants.DefaultWindowSize;
            _ordered = ordered;
            _pendingPackets = new PendingPacket[_windowSize];
            for (int i = 0; i < _pendingPackets.Length; i++)
                _pendingPackets[i] = new PendingPacket();

            if (_ordered)
            {
                _deliveryMethod = DeliveryMethod.ReliableOrdered;
                _receivedPackets = new NetPacket[_windowSize];
            }
            else
            {
                _deliveryMethod = DeliveryMethod.ReliableUnordered;
                _earlyReceived = new bool[_windowSize];
            }

            _localWindowStart = 0;
            _localSeqence = 0;
            _remoteSequence = 0;
            _remoteWindowStart = 0;
            _outgoingAcks = new NetPacket(PacketProperty.Ack, (_windowSize - 1) / BitsInByte + 2) {ChannelId = id};
        }

        //ProcessAck in packet
        private void ProcessAck(NetPacket packet)
        {
            if (packet.Size != _outgoingAcks.Size)
            {
                NetDebug.Write("[PA]Invalid acks packet size");
                return;
            }

            ushort ackWindowStart = packet.Sequence;
            int windowRel = NetUtils.RelativeSequenceNumber(_localWindowStart, ackWindowStart);
            if (ackWindowStart >= NetConstants.MaxSequence || windowRel < 0)
            {
                NetDebug.Write("[PA]Bad window start");
                return;
            }

            //check relevance
            if (windowRel >= _windowSize)
            {
                NetDebug.Write("[PA]Old acks");
                return;
            }

            byte[] acksData = packet.RawData;
            long ackTime = DateTime.UtcNow.Ticks;
            lock (_pendingPackets)
            {
                for (int pendingSeq = _localWindowStart;
                    pendingSeq != _localSeqence;
                    pendingSeq = (pendingSeq + 1) % NetConstants.MaxSequence)
                {
                    int rel = NetUtils.RelativeSequenceNumber(pendingSeq, ackWindowStart);
                    if (rel >= _windowSize)
                    {
                        NetDebug.Write("[PA]REL: " + rel);
                        break;
                    }

                    int pendingIdx = pendingSeq % _windowSize;
                    int currentByte = NetConstants.ChanneledHeaderSize + pendingIdx / BitsInByte;
                    int currentBit = pendingIdx % BitsInByte;
                    if ((acksData[currentByte] & (1 << currentBit)) == 0)
                    {
                        if (Peer.NetManager.EnableStatistics)
                        {
                            Peer.Statistics.IncrementPacketLoss();
                            Peer.NetManager.Statistics.IncrementPacketLoss();
                        }

                        //Skip false ack
                        NetDebug.Write($"[PA]False ack: {pendingSeq}");
                        continue;
                    }

                    if (pendingSeq == _localWindowStart)
                    {
                        //Move window
                        _localWindowStart = (_localWindowStart + 1) % NetConstants.MaxSequence;
                    }

                    //clear packet
                    if (_pendingPackets[pendingIdx].Clear(Peer, ackTime))
                        NetDebug.Write($"[PA]Removing reliableInOrder ack: {pendingSeq} - true");
                }
            }
        }

        protected override bool SendNextPackets()
        {
            long currentTime = DateTime.UtcNow.Ticks;
            if (_mustSendAcks && (!Peer.NetManager.OutboundPathActive ||
                currentTime - _lastAckTicks >= Peer.NetManager.OutboundPathAckIntervalMs * TimeSpan.TicksPerMillisecond))
            {
                _mustSendAcks = false;
                _lastAckTicks = currentTime;
                NetDebug.Write("[RR]SendAcks");
                lock(_outgoingAcks)
                    Peer.SendUserData(_outgoingAcks);
            }

            bool hasPendingPackets = false;

            lock (_pendingPackets)
            {
                var cc = Peer.Congestion;
                if (cc != null)
                {
                    // Congestion-controlled order: retransmissions first (they share the pacing budget and must not
                    // be starved by new data), then admit new packets while the window and pacer allow.
                    // High-jitter paths: the window only slides past its oldest packet, so one packet stuck in a delay
                    // spike holds up to DefaultWindowSize packets that already arrived. Once half the window is in use,
                    // packets in its first quarter that are older than the model RTT are sent again; whichever copy
                    // arrives first frees the window (stock LiteNet gets the same effect from blanket early resends).
                    long rescueTicks = cc.HighJitter &&
                                       NetUtils.RelativeSequenceNumber(_localSeqence, _localWindowStart) >= _windowSize / 2
                        ? cc.HolRescueTicks
                        : 0;
                    int offset = 0;
                    if (!Peer.FirstSendRound)
                        hasPendingPackets = _localWindowStart != _localSeqence;
                    else for (int pendingSeq = _localWindowStart; pendingSeq != _localSeqence; pendingSeq = (pendingSeq + 1) % NetConstants.MaxSequence)
                    {
                        if (_pendingPackets[pendingSeq % _windowSize].TrySend(currentTime, Peer,
                                offset++ < _windowSize / 4 ? rescueTicks : 0))
                            hasPendingPackets = true;
                    }
                    int quantum = Peer.SendQuantum;
                    lock (OutgoingQueue)
                    {
                        while (OutgoingQueue.Count > 0 && quantum-- > 0)
                        {
                            int rel = NetUtils.RelativeSequenceNumber(_localSeqence, _localWindowStart);
                            if (rel >= _windowSize || !cc.CanSendNew(currentTime))
                                break;
                            var netPacket = OutgoingQueue.Dequeue();
                            netPacket.Sequence = (ushort) _localSeqence;
                            netPacket.ChannelId = _id;
                            int idx = _localSeqence % _windowSize;
                            _pendingPackets[idx].Init(netPacket);
                            cc.OnNewPacketSent();
                            Peer.AdmittedPackets++;
                            _localSeqence = (_localSeqence + 1) % NetConstants.MaxSequence;
                            _pendingPackets[idx].TrySend(currentTime, Peer);
                            hasPendingPackets = true;
                        }
                    }
                    return hasPendingPackets || _mustSendAcks || OutgoingQueue.Count > 0;
                }

                //get packets from queue
                lock (OutgoingQueue)
                {
                    while (OutgoingQueue.Count > 0)
                    {
                        int relate = NetUtils.RelativeSequenceNumber(_localSeqence, _localWindowStart);
                        if (relate >= _windowSize)
                            break;

                        var netPacket = OutgoingQueue.Dequeue();
                        netPacket.Sequence = (ushort) _localSeqence;
                        netPacket.ChannelId = _id;
                        _pendingPackets[_localSeqence % _windowSize].Init(netPacket);
                        _localSeqence = (_localSeqence + 1) % NetConstants.MaxSequence;
                    }
                }

                //send
                for (int pendingSeq = _localWindowStart; pendingSeq != _localSeqence; pendingSeq = (pendingSeq + 1) % NetConstants.MaxSequence)
                {
                    // Please note: TrySend is invoked on a mutable struct, it's important to not extract it into a variable here
                    if (_pendingPackets[pendingSeq % _windowSize].TrySend(currentTime, Peer))
                        hasPendingPackets = true;
                }
            }

            return hasPendingPackets || _mustSendAcks || OutgoingQueue.Count > 0;
        }

        //Process incoming packet
        public override bool ProcessPacket(NetPacket packet)
        {
            if (packet.Property == PacketProperty.Ack)
            {
                ProcessAck(packet);
                return false;
            }
            int seq = packet.Sequence;
            if (seq >= NetConstants.MaxSequence)
            {
                NetDebug.Write("[RR]Bad sequence");
                return false;
            }

            int relate = NetUtils.RelativeSequenceNumber(seq, _remoteWindowStart);
            int relateSeq = NetUtils.RelativeSequenceNumber(seq, _remoteSequence);

            if (relateSeq > _windowSize)
            {
                NetDebug.Write("[RR]Bad sequence");
                return false;
            }

            //Drop bad packets
            if (relate < 0)
            {
                //Too old packet doesn't ack
                NetDebug.Write("[RR]ReliableInOrder too old");
                return false;
            }
            if (relate >= _windowSize * 2)
            {
                //Some very new packet
                NetDebug.Write("[RR]ReliableInOrder too new");
                return false;
            }

            //If very new - move window
            int ackIdx;
            int ackByte;
            int ackBit;
            lock (_outgoingAcks)
            {
                if (relate >= _windowSize)
                {
                    //New window position
                    int newWindowStart = (_remoteWindowStart + relate - _windowSize + 1) % NetConstants.MaxSequence;
                    _outgoingAcks.Sequence = (ushort) newWindowStart;

                    //Clean old data
                    while (_remoteWindowStart != newWindowStart)
                    {
                        ackIdx = _remoteWindowStart % _windowSize;
                        ackByte = NetConstants.ChanneledHeaderSize + ackIdx / BitsInByte;
                        ackBit = ackIdx % BitsInByte;
                        _outgoingAcks.RawData[ackByte] &= (byte) ~(1 << ackBit);
                        _remoteWindowStart = (_remoteWindowStart + 1) % NetConstants.MaxSequence;
                    }
                }

                //Final stage - process valid packet
                //trigger acks send
                _mustSendAcks = true;

                ackIdx = seq % _windowSize;
                ackByte = NetConstants.ChanneledHeaderSize + ackIdx / BitsInByte;
                ackBit = ackIdx % BitsInByte;
                if ((_outgoingAcks.RawData[ackByte] & (1 << ackBit)) != 0)
                {
                    NetDebug.Write("[RR]ReliableInOrder duplicate");
                    //because _mustSendAcks == true
                    AddToPeerChannelSendQueue();
                    return false;
                }

                //save ack
                _outgoingAcks.RawData[ackByte] |= (byte) (1 << ackBit);
            }

            AddToPeerChannelSendQueue();

            //detailed check
            if (seq == _remoteSequence)
            {
                NetDebug.Write("[RR]ReliableInOrder packet succes");
                Peer.AddReliablePacket(_deliveryMethod, packet);
                _remoteSequence = (_remoteSequence + 1) % NetConstants.MaxSequence;

                if (_ordered)
                {
                    NetPacket p;
                    while ((p = _receivedPackets[_remoteSequence % _windowSize]) != null)
                    {
                        //process holden packet
                        _receivedPackets[_remoteSequence % _windowSize] = null;
                        Peer.AddReliablePacket(_deliveryMethod, p);
                        _remoteSequence = (_remoteSequence + 1) % NetConstants.MaxSequence;
                    }
                }
                else
                {
                    while (_earlyReceived[_remoteSequence % _windowSize])
                    {
                        //process early packet
                        _earlyReceived[_remoteSequence % _windowSize] = false;
                        _remoteSequence = (_remoteSequence + 1) % NetConstants.MaxSequence;
                    }
                }
                return true;
            }

            //holden packet
            if (_ordered)
            {
                _receivedPackets[ackIdx] = packet;
            }
            else
            {
                _earlyReceived[ackIdx] = true;
                Peer.AddReliablePacket(_deliveryMethod, packet);
            }
            return true;
        }
    }
}
