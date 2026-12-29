using System.Text;
using OpenSSH_GUI.Core.Enums;
using OpenSSH_GUI.Core.Extensions;
using OpenSSH_GUI.Core.Lib.AuthorizedKeys;
using OpenSSH_GUI.Core.Lib.HostKeys;
using OpenSSH_GUI.Core.Lib.KnownHosts;
using ReactiveUI;
using ReactiveUI.Primitives;
using ReactiveUI.Primitives.Disposables;
using ReactiveUI.SourceGenerators;
using Tmds.Ssh;

namespace OpenSSH_GUI.Core.Lib.Misc;

public sealed partial class ServerConnection : ReactiveObject, IDisposable
{
    private const string RemoteSshDirectory = ".ssh";

    private const UnixFilePermissions RemoteSshFileMode = UnixFilePermissions.UserRead | UnixFilePermissions.UserWrite;

    private const UnixFilePermissions RemoteSshDirectoryMode = RemoteSshFileMode | UnixFilePermissions.UserExecute;

    private readonly MultipleDisposable _disposables = new();

    private readonly Func<HostKeyInfo, bool> _hostKeyValidator;

    private readonly ConnectionCredentials? _jumpHost;

    private SshClient? _client;

    private SftpClient? _sftp;

    [ObservableAsProperty]
    public partial string ConnectionString { get; }

    [Reactive(SetModifier = AccessModifier.Private)]
    private DateTime _connectionTime = DateTime.Now;

    [Reactive(SetModifier = AccessModifier.Private)]
    private bool _isConnected;

    [Reactive(SetModifier = AccessModifier.Private)]
    private PlatformID _serverOs = PlatformID.Other;

    private ServerConnection(ConnectionCredentials? credentials = null,
        Func<HostKeyInfo, bool>? hostKeyValidator = null, ConnectionCredentials? jumpHost = null)
    {
        _jumpHost = jumpHost;
        ConnectionCredentials = credentials ?? ConnectionCredentials.Empty;
        // Without a validator every host key would be accepted - reject unless explicitly verified.
        _hostKeyValidator = hostKeyValidator ?? (_ => false);

        _connectionStringHelper = this.WhenAnyValue(obj => obj.IsConnected)
            .Select(c => c ? $"{ConnectionCredentials.Username}@{ConnectionCredentials.Hostname}" : string.Empty)
            .ToProperty(this, obj => obj.ConnectionString, string.Empty)
            .DisposeWith(_disposables);
    }

    public static ServerConnection Empty { get; } = new();

    private ConnectionCredentials ConnectionCredentials
    {
        get;
        init => this.RaiseAndSetIfChanged(ref field, value);
    }

    /// <summary>Runs over the same connection as the commands, so the host key is verified once.</summary>
    private SftpClient Sftp => _sftp ?? throw new InvalidOperationException("There is no connection to a server.");

    /// <inheritdoc />
    public void Dispose()
    {
        _disposables.Dispose();
        _sftp?.Dispose();
        _client?.Dispose();
    }

    /// <summary>
    ///     Creates a connection for the given credentials.
    /// </summary>
    /// <param name="credentials">The credentials used to authenticate.</param>
    /// <param name="hostKeyValidator">
    ///     Decides whether the host key presented by the server is trusted. The connection is aborted
    ///     during the key exchange when it returns <c>false</c>.
    /// </param>
    public static ServerConnection WithCredentials(ConnectionCredentials credentials,
        Func<HostKeyInfo, bool> hostKeyValidator, ConnectionCredentials? jumpHost = null) => new(credentials, hostKeyValidator, jumpHost);

    private SshClientSettings CreateSettings(ConnectionCredentials credentials, Proxy? proxy = null) => new()
    {
        HostName = credentials.Hostname,
        Port = credentials.Port,
        UserName = credentials.Username,
        Credentials = credentials.GetCredentials(),
        Proxy = proxy,
        KeepAliveInterval = TimeSpan.FromSeconds(10),
        // The caller limits the time, see ServerConnectionService. An infinite value is not allowed here.
        ConnectTimeout = TimeSpan.FromMinutes(1),
        AutoConnect = false,
        AutoReconnect = false,
        // KnownHostKeyStore alone decides. Tmds.Ssh neither reads nor writes known_hosts files.
        UserKnownHostsFilePaths = [],
        GlobalKnownHostsFilePaths = [],
        UpdateKnownHostsFileAfterAuthentication = false,
        HostAuthentication = (context, _) => ValueTask.FromResult(_hostKeyValidator(ToHostKeyInfo(context.ConnectionInfo)))
    };

    private static HostKeyInfo ToHostKeyInfo(SshConnectionInfo connection) =>
        new(connection.HostName, connection.Port, Convert.FromBase64String(connection.ServerKey.Key.ToString().Split(' ')[1]));

    public async ValueTask<bool> ConnectToServerAsync(CancellationToken token = default)
    {
        _client = new SshClient(CreateSettings(ConnectionCredentials, _jumpHost is null ? null : new SshProxy(CreateSettings(_jumpHost))));
        await _client.ConnectAsync(token);
        _sftp = await _client.OpenSftpClientAsync(token);
        IsConnected = true;
        if (!IsConnected) return ServerOs != PlatformID.Other && IsConnected;
        ServerOs = await GetServerOsAsync(token);
        ConnectionTime = DateTime.Now;
        return ServerOs != PlatformID.Other && IsConnected;
    }

    public ValueTask<bool> DisconnectFromServerAsync(CancellationToken token = default)
    {
        try
        {
            _sftp?.Dispose();
            _client?.Dispose();
            IsConnected = false;
            return ValueTask.FromResult(true);
        }
        catch (Exception)
        {
            return ValueTask.FromResult(false);
        }
    }

    public async ValueTask<KnownHostsFile> GetKnownHostsFromServerAsync(CancellationToken token = default) =>
        KnownHostsFile.Parse(await ReadRemoteFileAsync(SshConfigFiles.Known_Hosts, token));

    /// <summary>Removes the marked keys from the <c>known_hosts</c> file of the server.</summary>
    public async ValueTask WriteKnownHostsToServerAsync(KnownHostsFile knownHostsFile, CancellationToken token = default)
    {
        if (!knownHostsFile.ChangesMade) return;
        var current = await ReadRemoteFileAsync(SshConfigFiles.Known_Hosts, token);
        await WriteRemoteFileAsync(SshConfigFiles.Known_Hosts, knownHostsFile.ApplyTo(current), token);
    }

    public async ValueTask<AuthorizedKeysFile> GetAuthorizedKeysFromServerAsync(CancellationToken token = default) =>
        AuthorizedKeysFile.Parse(await ReadRemoteFileAsync(SshConfigFiles.Authorized_Keys, token));

    /// <summary>Applies the changes to the <c>authorized_keys</c> file of the server.</summary>
    public async ValueTask WriteAuthorizedKeysChangesToServerAsync(AuthorizedKeysFile authorizedKeysFile,
        CancellationToken token = default)
    {
        if (!authorizedKeysFile.ChangesMade) return;
        var current = await ReadRemoteFileAsync(SshConfigFiles.Authorized_Keys, token);
        await WriteRemoteFileAsync(SshConfigFiles.Authorized_Keys, authorizedKeysFile.ApplyTo(current), token);
    }

    /// <summary>
    ///     Returns the SFTP path of the given file inside the remote user's SSH directory.
    ///     The path is relative to the SFTP working directory, which is the user's home directory
    ///     on both OpenSSH for Unix and OpenSSH for Windows.
    /// </summary>
    private static string GetRemotePath(SshConfigFiles file) =>
        $"{RemoteSshDirectory}/{Enum.GetName(file)!.ToLowerInvariant()}";

    /// <summary>
    ///     Reads the given remote file via SFTP. A missing file yields an empty text.
    /// </summary>
    private async ValueTask<string> ReadRemoteFileAsync(SshConfigFiles file, CancellationToken token)
    {
        if (!IsConnected) throw new InvalidOperationException("There is no connection to a server.");
        var path = GetRemotePath(file);
        if (await Sftp.GetAttributesAsync(path, true, token) is null) return string.Empty;
        using var content = new MemoryStream();
        await Sftp.DownloadFileAsync(path, content, null, token);
        return Encoding.UTF8.GetString(content.ToArray());
    }

    /// <summary>
    ///     Replaces the contents of the given remote file via SFTP and keeps its access rights. Missing files and the
    ///     SSH directory are created with owner-only permissions on Unix hosts.
    /// </summary>
    private async ValueTask WriteRemoteFileAsync(SshConfigFiles file, string content, CancellationToken token)
    {
        var path = GetRemotePath(file);
        var isUnix = ServerOs is PlatformID.Unix or PlatformID.MacOSX;

        if (await Sftp.GetAttributesAsync(RemoteSshDirectory, true, token) is null)
            await Sftp.CreateNewDirectoryAsync(RemoteSshDirectory, false, RemoteSshDirectoryMode, token);

        var existing = await Sftp.GetAttributesAsync(path, true, token);
        var bytes = new UTF8Encoding(false).GetBytes(content);

        // On Windows a new file would lose the access rights of the old one. A write-protected file must stay unchanged.
        if (existing is not null && isUnix && existing.Permissions.HasFlag(UnixFilePermissions.UserWrite) &&
            await TryReplaceRemoteFileAsync(path, existing, bytes, token)) return;

        await OverwriteRemoteFileAsync(path, bytes, token);
    }

    /// <summary>
    ///     Writes a temporary file and renames it. An interrupted transfer leaves the old file unchanged, which matters because
    ///     an empty <c>authorized_keys</c> locks the user out.
    /// </summary>
    /// <returns>
    ///     <see langword="false" /> if the server does not allow to create or rename files here. The old file is unchanged then.
    /// </returns>
    private async ValueTask<bool> TryReplaceRemoteFileAsync(string path, FileEntryAttributes existing, byte[] bytes, CancellationToken token)
    {
        // The resolved path, so a symbolic link stays and only its target is replaced.
        var target = await Sftp.GetRealPathAsync(path, token);
        var temporary = $"{target}.{Guid.NewGuid():N}.tmp";
        var renamed = false;
        try
        {
            await using (var remoteFile = await Sftp.CreateNewFileAsync(temporary, FileAccess.Write, new FileOpenOptions { CreatePermissions = RemoteSshFileMode }, token))
            {
                await remoteFile.WriteAsync(bytes, token);
                await remoteFile.CloseAsync(token);
            }

            // The new file belongs to the login user. Another owner can only be kept by writing into the old file.
            if ((await Sftp.GetAttributesAsync(temporary, true, token))?.Uid != existing.Uid) return false;
            await Sftp.SetAttributesAsync(temporary, existing.Permissions, cancellationToken: token);
            await Sftp.RenameAsync(temporary, target, token);
            renamed = true;
            return true;
        }
        // Prototype: Tmds.Ssh 0.91.0 has no posix-rename@openssh.com, so OpenSSH answers "Failure" when the target exists.
        catch (SftpException e) when (e.Error is SftpError.PermissionDenied or SftpError.Unsupported or SftpError.Failure)
        {
            return false;
        }
        finally
        {
            if (!renamed) await TryDeleteRemoteFileAsync(temporary);
        }
    }

    /// <summary>
    ///     Writes into the existing file, or creates it, and shortens it only at the end, so it is never empty when the transfer is interrupted.
    /// </summary>
    private async ValueTask OverwriteRemoteFileAsync(string path, byte[] bytes, CancellationToken token)
    {
        await using var remoteFile = await Sftp.OpenOrCreateFileAsync(path, FileAccess.Write, new FileOpenOptions { CreatePermissions = RemoteSshFileMode }, token);
        await remoteFile.WriteAsync(bytes, token);
        await remoteFile.SetLengthAsync(bytes.Length, token);
        await remoteFile.CloseAsync(token);
    }

    private async ValueTask TryDeleteRemoteFileAsync(string path)
    {
        try
        {
            await Sftp.DeleteFileAsync(path, CancellationToken.None);
        }
        catch (Exception e) when (e is SshException or IOException or ObjectDisposedException)
        {
            // The error of the transfer itself is the one that the user has to see.
        }
    }

    private async ValueTask<PlatformID> GetServerOsAsync(CancellationToken token = default)
    {
        if ((await ExecuteAsync("uname -s", token)).ExitCode == 0) return PlatformID.Unix;
        var (exitCode, output) = await ExecuteAsync("cmd /c ver", token);
        return exitCode == 0 && output.Contains("Windows", StringComparison.OrdinalIgnoreCase) ? PlatformID.Win32NT : PlatformID.Other;
    }

    private async ValueTask<(int ExitCode, string Output)> ExecuteAsync(string command, CancellationToken token)
    {
        using var process = await _client!.ExecuteAsync(command, token);
        var (output, _) = await process.ReadToEndAsStringAsync(token);
        return (await process.GetExitCodeAsync(token), output);
    }
}
