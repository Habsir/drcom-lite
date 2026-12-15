Set fso = CreateObject("Scripting.FileSystemObject")
Set shell = CreateObject("WScript.Shell")
baseDir = fso.GetParentFolderName(WScript.ScriptFullName)
scriptPath = fso.BuildPath(baseDir, "run_gui.pyw")

shell.CurrentDirectory = baseDir
On Error Resume Next
shell.Run "pythonw """ & scriptPath & """", 0, False
If Err.Number <> 0 Then
    Err.Clear
    shell.Run "pyw """ & scriptPath & """", 0, False
End If
On Error GoTo 0
