namespace FxSsh.Messages
{
    /// <summary>
    /// Represents the SSH_MSG_DEBUG (4) message. The server has no use for
    /// the peer's debug text, so the contents are not parsed.
    /// </summary>
    [Message("SSH_MSG_DEBUG", MessageNumber)]
    public class DebugMessage : Message
    {
        internal const byte MessageNumber = 4;

        /// <summary>Gets the SSH message number for SSH_MSG_DEBUG (4).</summary>
        public override byte MessageType { get { return MessageNumber; } }

        /// <summary>Accepts the payload without parsing it.</summary>
        protected override void OnLoad(SshDataReader reader)
        {
        }
    }
}
