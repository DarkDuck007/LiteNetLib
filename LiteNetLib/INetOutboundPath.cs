namespace LiteNetLib
{
    /// <summary>
    /// Moz fork: a way out for this manager's packets other than its UDP socket (Moz MPRoam: several TCP/WebSocket
    /// connections that repair loss and control congestion themselves). While <see cref="IsActive"/>, packets go to
    /// <see cref="TrySend"/>, and new reliable data is admitted by <see cref="HasRoom"/> alone: the congestion window and
    /// pacing would be a second control loop on top of the connections' own. Called from several threads; must not block.
    /// </summary>
    public interface INetOutboundPath
    {
        bool IsActive { get; }
        /// <summary>Whether another full-size data packet should be handed over now.</summary>
        bool HasRoom { get; }
        /// <summary>
        /// Takes one packet. False: send it over UDP instead. <paramref name="route"/> is the connection that carries it,
        /// with the packet's place in it, or null if the packet was dropped.
        /// </summary>
        bool TrySend(byte[] data, int start, int length, out INetOutboundRoute route, out long position);
    }

    /// <summary>
    /// One connection of an outbound path. It knows what has arrived, so a packet on it is lost only if the connection
    /// closed, or if the packet arrived and still was not acknowledged. Judging by time or by order (RTO, RACK) resent
    /// about a third of an upload over two networks with 7 and 100+ ms of delay.
    /// </summary>
    public interface INetOutboundRoute
    {
        bool IsClosed { get; }
        bool HasDelivered(long position);
        /// <summary>Nothing has arrived for suspiciously long: time and order decide about its packets again.</summary>
        bool IsStuck { get; }
    }

    /// <summary>Where a packet (or the merged datagram it is part of) went; Route is null until sent, over UDP, or if dropped.</summary>
    internal sealed class OutboundTicket
    {
        public INetOutboundRoute Route;
        public long Position;
    }
}
