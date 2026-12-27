namespace FxSsh.Messages.Connection
{
    /// <summary>
    /// Represents the SSH_MSG_CHANNEL_EXTENDED_DATA (95) message. No service
    /// takes extended data from a client, so only its size is kept.
    /// </summary>
    [Message("SSH_MSG_CHANNEL_EXTENDED_DATA", MessageNumber)]
    public class ChannelExtendedDataMessage : ConnectionServiceMessage
    {
        internal const byte MessageNumber = 95;

        /// <summary>Gets the recipient channel: the channel number this message is addressed to.</summary>
        public uint RecipientChannel { get; private set; }

        /// <summary>Gets the kind of data, for example 1 for stderr.</summary>
        public uint DataTypeCode { get; private set; }

        /// <summary>Gets the number of data bytes the message carried.</summary>
        public int DataLength { get; private set; }

        /// <summary>Gets the message number that identifies this message as SSH_MSG_CHANNEL_EXTENDED_DATA.</summary>
        public override byte MessageType { get { return MessageNumber; } }

        /// <summary>Reads the recipient channel, data type and data size from the incoming packet.</summary>
        /// <param name="reader">The reader positioned at the start of the message payload.</param>
        protected override void OnLoad(SshDataReader reader)
        {
            RecipientChannel = reader.ReadUInt32();
            DataTypeCode = reader.ReadUInt32();
            DataLength = reader.ReadBinaryAsMemory().Length;
        }
    }
}
