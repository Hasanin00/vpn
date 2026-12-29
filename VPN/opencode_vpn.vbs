' Launch OpenCode through the local VPN HTTP proxy (127.0.0.1:10809).
' OpenCode (Bun) ignores the Windows system proxy, so without these variables
' its requests to openrouter.ai go directly from the Russian IP and get
' "Access denied by security policy". This launcher sets the proxy variables only
' for OpenCode and its background service, restarts the service so it picks them
' up, and starts the app.

Option Explicit

Dim sh, fso, env
Set sh = CreateObject("WScript.Shell")
Set fso = CreateObject("Scripting.FileSystemObject")
Set env = sh.Environment("PROCESS")
env("HTTP_PROXY") = "http://127.0.0.1:10809"
env("HTTPS_PROXY") = "http://127.0.0.1:10809"
env("ALL_PROXY") = "http://127.0.0.1:10809"
env("NO_PROXY") = "localhost,127.0.0.1,::1"

Function NewestCli()
    Dim base, folder, f, bestName, bestPath
    NewestCli = ""
    base = sh.ExpandEnvironmentStrings("%APPDATA%\rune-opencode.stable\cli")
    If Not fso.FolderExists(base) Then Exit Function
    Set folder = fso.GetFolder(base)
    bestName = ""
    For Each f In folder.SubFolders
        If fso.FileExists(f.Path & "\opencode-cli.exe") Then
            If bestName = "" Or f.Name > bestName Then
                bestName = f.Name
                bestPath = f.Path & "\opencode-cli.exe"
            End If
        End If
    Next
    NewestCli = bestPath
End Function

Dim cli, app, rc
cli = NewestCli()
If cli <> "" Then
    ' 0 = hidden window, True = wait for completion
    rc = sh.Run("""" & cli & """ service restart", 0, True)
End If

app = sh.ExpandEnvironmentStrings("%LOCALAPPDATA%\Programs\ai.opencode.desktop\opencode-desktop.exe")
If fso.FileExists(app) Then
    sh.Run """" & app & """", 1, False
End If
