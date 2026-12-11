namespace Smb.Wire;

public static class WireConstants
{
    public const int HeaderSize = 64;

    public const ushort CmdNegotiate = 0x0000;
    public const ushort CmdSessionSetup = 0x0001;
    public const ushort CmdLogoff = 0x0002;
    public const ushort CmdTreeConnect = 0x0003;
    public const ushort CmdTreeDisconnect = 0x0004;
    public const ushort CmdCreate = 0x0005;
    public const ushort CmdClose = 0x0006;
    public const ushort CmdFlush = 0x0007;
    public const ushort CmdRead = 0x0008;
    public const ushort CmdWrite = 0x0009;
    public const ushort CmdLock = 0x000A;
    public const ushort CmdIoctl = 0x000B;
    public const ushort CmdCancel = 0x000C;
    public const ushort CmdEcho = 0x000D;
    public const ushort CmdQueryDirectory = 0x000E;
    public const ushort CmdChangeNotify = 0x000F;
    public const ushort CmdQueryInfo = 0x0010;
    public const ushort CmdSetInfo = 0x0011;
    public const ushort CmdOplockBreak = 0x0012;
    public const ushort CmdServerNotify = 0x0013;

    public const uint FlagServerToRedir = 0x00000001;
    public const uint FlagAsyncCommand = 0x00000002;
    public const uint FlagRelatedOps = 0x00000004;
    public const uint FlagSigned = 0x00000008;
    public const uint FlagPriorityMask = 0x00000070;
    public const uint FlagDfsOperations = 0x10000000;
    public const uint FlagReplayOperation = 0x20000000;

    public const ushort DialectSMB202 = 0x0202;
    public const ushort DialectSMB21 = 0x0210;
    public const ushort DialectSMB30 = 0x0300;
    public const ushort DialectSMB302 = 0x0302;
    public const ushort DialectSMB311 = 0x0311;
    public const ushort DialectWildcard = 0x02FF;

    public const ushort SigningEnabled = 0x0001;
    public const ushort SigningRequired = 0x0002;

    public const ushort SessionFlagIsGuest = 0x0001;
    public const ushort SessionFlagIsNull = 0x0002;
    public const ushort SessionFlagEncryptData = 0x0004;

    public const uint CapDFS = 0x00000001;
    public const uint CapLeasing = 0x00000002;
    public const uint CapLargeMTU = 0x00000004;
    public const uint CapMultiChannel = 0x00000008;
    public const uint CapPersistentHandles = 0x00000010;
    public const uint CapDirectoryLeasing = 0x00000020;
    public const uint CapEncryption = 0x00000040;
    public const uint CapNotifications = 0x00000080;

    public const uint FileDeleteOnClose = 0x00001000;

    public const ushort CtxPreauthIntegrity = 0x0001;
    public const ushort CtxEncryption = 0x0002;
    public const ushort CtxCompression = 0x0003;
    public const ushort CtxNetname = 0x0005;
    public const ushort CtxTransport = 0x0006;
    public const ushort CtxRDMATransform = 0x0007;
    public const ushort CtxSigning = 0x0008;

    public const byte ShareTypeDisk = 0x01;
    public const byte ShareTypePipe = 0x02;
    public const byte ShareTypePrint = 0x03;

    public const int FileDirectoryInformation = 0x01;
    public const int FileFullDirectoryInformation = 0x02;
    public const int FileBothDirectoryInformation = 0x03;
    public const int FileNamesInformation = 0x0c;
    public const int FileIdBothDirectoryInformation = 0x25;

    public const uint FileSupersede = 0x00000000;
    public const uint FileOpen = 0x00000001;
    public const uint FileCreate = 0x00000002;
    public const uint FileOpenIf = 0x00000003;
    public const uint FileOverwrite = 0x00000004;
    public const uint FileOverwriteIf = 0x00000005;

    public const uint FileDirectoryFile = 0x00000001;

    public const uint FileSuperseded = 0x00000000;
    public const uint FileOpened = 0x00000001;
    public const uint FileCreated = 0x00000002;
    public const uint FileOverwritten = 0x00000003;

    public const ushort CloseFlagPostQueryAttrib = 0x0001;

    public const byte QueryDirRestartScans = 0x01;
    public const byte QueryDirReturnSingle = 0x02;
    public const byte QueryDirIndexSpecified = 0x04;
    public const byte QueryDirReopen = 0x10;

    /// <summary>The recursive watch flag in an SMB2 CHANGE_NOTIFY request.</summary>
    public const ushort ChangeNotifyWatchTree = 0x0001;

    public const byte InfoFile = 0x01;
    public const byte InfoFilesystem = 0x02;
    public const byte InfoSecurity = 0x03;
    public const byte InfoQuota = 0x04;

    public const byte FileBasicInfoClass = 0x04;
    public const byte FileStandardInfoClass = 0x05;
    public const byte FileAllInformation = 0x12;
    public const byte FileAlternateNameInformation = 0x15;
    public const byte FileStreamInformation = 0x16;
    public const byte FileNetworkOpenInformation = 0x22;
    public const byte FileNormalizedNameInformation = 0x30;

    public const byte FileDispositionInformation = 0x0D;
    public const byte FileAllocationInformation = 0x13;
    public const byte FileEndOfFileInformation = 0x14;
    public const byte FileRenameInformation = 0x0A;

    public const byte FileFsVolumeInformation = 0x01;
    public const byte FileFsSizeInformation = 0x03;
    public const byte FileFsDeviceInformation = 0x04;
    public const byte FileFsAttributeInformation = 0x05;
    public const byte FileFsFullSizeInformation = 0x07;
    public const byte FileFsSectorSizeInformation = 0x0B;

    public const uint LockFlagSharedLock = 0x00000001;
    public const uint LockFlagExclusiveLock = 0x00000002;
    public const uint LockFlagUnlock = 0x00000004;
    public const uint LockFlagFailImmediately = 0x00000010;

    public const uint FSCTLDfsGetReferrals = 0x00060194;
    public const uint FSCTLDfsGetReferralsEx = 0x000601B0;
    public const uint FSCTLSrvCopychunk = 0x001440F2;
    public const uint FSCTLSrvEnumerateSnapshots = 0x00144064;
    public const uint FSCTLSrvRequestResumeKey = 0x00140078;
    public const uint FSCTLQueryNetworkInterfaceInfo = 0x001401FC;
    public const uint FSCTLValidateNegotiateInfo = 0x00140204;
    public const uint FSCTLLMRRequestResiliency = 0x001401D4;
    public const uint FSCTLPipeWait = 0x00110018;
    public const uint FSCTLPipeTransceive = 0x0011C017;

    public const uint StatusSuccess = 0x00000000;
    public const uint StatusPending = 0x00000103;
    public const uint StatusNotifyEnumDirectory = 0x0000010C;
    public const uint StatusCancelled = 0xC0000120;
    public const uint StatusInvalidHandle = 0xC0000008;
    public const uint StatusNotImplemented = 0xC0000002;
    public const uint StatusInfoLengthMismatch = 0xC0000004;
    public const uint StatusInvalidInfoClass = 0xC0000003;
    public const uint StatusInvalidParameter = 0xC000000D;
    public const uint StatusFsDriverRequired = 0xC000019C;
    public const uint StatusNoSuchFile = 0xC000000F;
    public const uint StatusInvalidDeviceRequest = 0xC0000010;
    public const uint StatusEndOfFile = 0xC0000011;
    public const uint StatusMoreProcessingRequired = 0xC0000016;
    public const uint StatusNoMemory = 0xC0000017;
    public const uint StatusAccessDenied = 0xC0000022;
    public const uint StatusBufferTooSmall = 0xC0000023;
    public const uint StatusObjectNameNotFound = 0xC0000034;
    public const uint StatusObjectNameCollision = 0xC0000035;
    public const uint StatusObjectPathNotFound = 0xC000003A;
    public const uint StatusInsufficientResources = 0xC000009A;
    public const uint StatusFileIsADirectory = 0xC00000BA;
    public const uint StatusNotSupported = 0xC00000BB;
    public const uint StatusNotADirectory = 0xC0000103;
    public const uint StatusFileClosed = 0xC0000128;
    public const uint StatusInvalidDeviceState = 0xC0000184;
    public const uint StatusLogonFailure = 0xC000006D;
    public const uint StatusBadNetworkName = 0xC00000CC;
    public const uint StatusNetworkNameDeleted = 0xC00000C9;
    public const uint StatusLockConflict = 0xC0000054;
    public const uint StatusLockNotGranted = 0xC0000055;
    public const uint StatusRangeNotLocked = 0xC000007A;
    public const uint StatusDiskFull = 0xC000007F;
    public const uint StatusFileTooLarge = 0xC0000904;
    public const uint StatusBufferOverflow = 0x80000005;
    public const uint StatusInvalidLockRange = 0xC00001A1;
    public const uint StatusNoMoreFiles = 0x80000006;
    public const uint StatusUserSessionDeleted = 0xC0000203;

    public const int FileDirInfoMinSize = 64;
    public const int FileFullDirInfoMinSize = 68;
    public const int FileBothDirInfoMinSize = 94;
    public const int FileIdBothDirInfoMinSize = 104;

    public static ReadOnlySpan<byte> Smb2ProtocolId => [0xFE, (byte)'S', (byte)'M', (byte)'B'];
}
