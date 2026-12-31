using System.ComponentModel;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;
using OpenSentinel.Core.Messages;

namespace OpenSentinel.Service;

/// <summary>
/// Legt die Pipe an und prüft die Gegenstelle. Alle Sperren wirken unabhängig voneinander; das Konzept steht in
/// docs/SecurityModel.md.
/// </summary>
/// <param name="Name">In Tests ein eigener Name, der ohne Administratorrechte angelegt werden kann.</param>
/// <param name="TestAccount">Nur für Tests ohne Administratorrechte: das Konto, unter dem der Dienst dort läuft.</param>
internal sealed partial record PipeEndpoint(string Name = PipeProtocol.PipeName, SecurityIdentifier? TestAccount = null)
{
    public const int MaxConnections = 4;

    private const uint AccessDuplex = 0x3;
    private const uint FlagOverlapped = 0x40000000;
    private const uint FlagFirstPipeInstance = 0x00080000;
    private const uint RejectRemoteClients = 0x8;
    private const uint BufferBytes = 64 * 1024;

    private static SecurityIdentifier Network => new(WellKnownSidType.NetworkSid, null);

    /// <summary>Ob diese Pipe nur mit Administratorrechten angelegt werden kann.</summary>
    public bool RequiresPrivileges => Name.StartsWith(@"ProtectedPrefix\", StringComparison.OrdinalIgnoreCase);

    /// <param name="first">
    /// Die erste Instanz gelingt nur, wenn es die Pipe noch nicht gibt. So landet der Dienst nie in einer fremden.
    /// </param>
    public unsafe NamedPipeServerStream Create(SecurityIdentifier user, bool first)
    {
        fixed (byte* descriptor = CreateSecurity(user).GetSecurityDescriptorBinaryForm())
        {
            var attributes = new SecurityAttributes
            {
                Length = sizeof(SecurityAttributes),
                Descriptor = (nint)descriptor,
                InheritHandle = 0,
            };
            var handle = CreateNamedPipe(
                @"\\.\pipe\" + Name,
                AccessDuplex | FlagOverlapped | (first ? FlagFirstPipeInstance : 0),
                RejectRemoteClients,
                MaxConnections,
                BufferBytes,
                BufferBytes,
                0,
                &attributes);
            if (handle.IsInvalid)
            {
                var error = new Win32Exception();
                handle.Dispose();
                throw new IOException(error.Message, error);
            }

            return new NamedPipeServerStream(PipeDirection.InOut, isAsync: true, isConnected: false, handle);
        }
    }

    /// <summary>
    /// Ob genau dieser Benutzer verbunden ist. Erst nach dem ersten Lesen aufrufen, vorher kennt Windows die
    /// Gegenstelle nicht.
    /// </summary>
    public static bool IsUser(NamedPipeServerStream pipe, SecurityIdentifier user)
    {
        ArgumentNullException.ThrowIfNull(pipe);
        WindowsIdentity? client = null;
        void Capture() => client = WindowsIdentity.GetCurrent(ifImpersonating: true);
        try
        {
            // Unter der Identität des Clients darf der Dienst nichts öffnen, also auch keine Bibliothek nachladen.
            // Der Aufruf vorab lädt alles Nötige, und ausgewertet wird erst danach wieder als Dienst.
            using (WindowsIdentity.GetCurrent())
            {
                Capture();
            }

            pipe.RunAsClient(Capture);
            return client?.User == user && client.Groups?.Contains(Network) == false;
        }
        // Etwa wenn sich der Client anonym verbindet oder schon getrennt ist.
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or SecurityException
            or InvalidOperationException or ArgumentException)
        {
            return false;
        }
        finally
        {
            client?.Dispose();
        }
    }

    internal PipeSecurity CreateSecurity(SecurityIdentifier user)
    {
        var security = new PipeSecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.AddAccessRule(new PipeAccessRule(Network, PipeAccessRights.FullControl, AccessControlType.Deny));
        foreach (var administrator in new[] { WellKnownSidType.LocalSystemSid, WellKnownSidType.BuiltinAdministratorsSid })
        {
            security.AddAccessRule(new PipeAccessRule(
                new SecurityIdentifier(administrator, null), PipeAccessRights.FullControl, AccessControlType.Allow));
        }

        if (TestAccount is not null)
        {
            security.AddAccessRule(new PipeAccessRule(TestAccount, PipeAccessRights.FullControl, AccessControlType.Allow));
        }

        // Ohne CreateNewInstance: Der Benutzer kann sich nicht als weitere Instanz des Dienstes ausgeben.
        security.AddAccessRule(new PipeAccessRule(user, PipeAccessRights.ReadWrite, AccessControlType.Allow));
        if (Environment.IsPrivilegedProcess)
        {
            // Daran erkennt die Oberfläche den Dienst.
            security.SetOwner(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null));
        }

        return security;
    }

    [LibraryImport("kernel32.dll", EntryPoint = "CreateNamedPipeW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static unsafe partial SafePipeHandle CreateNamedPipe(
        string name, uint openMode, uint pipeMode, uint maxInstances, uint outBufferSize, uint inBufferSize, uint defaultTimeout,
        SecurityAttributes* attributes);

    [StructLayout(LayoutKind.Sequential)]
    private struct SecurityAttributes
    {
        public int Length;
        public nint Descriptor;
        public int InheritHandle;
    }
}
