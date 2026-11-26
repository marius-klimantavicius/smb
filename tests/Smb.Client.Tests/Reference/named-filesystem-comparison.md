# SMB 3.0 named filesystem comparison

The managed client and go-smb2 v1.1.0 matched the 14 live filesystem cases on the Go and managed disk examples and on their memory examples. This extends the [named suite at fdcb697](named-suite-fdcb697.md), which ran the Go client on both servers. The original paired replay used NTLMv2, ordinary signing policy, and each client's default credit balance of 128. It built the managed sources at `de2e333` and verified the pinned Go client and server module digests.

| Fixture | Pinned Go outcomes and managed equivalents | Residue after either client |
| --- | --- | --- |
| Go and managed disk | 1 pass, 13 failures | The same 12 empty directories in `documents`. Both other shares stayed empty. |
| Go and managed memory | 5 passes, 8 failures, 1 skip equivalent | The same 36 root names containing literal backslashes. |
| Samba 4.22.10 ordinary | 14 passes | Empty writable share. |

The disk cases that call `Mkdir` stopped at their first directory CREATE. Both clients reported operation `mkdir`, the same case path after process ID normalization, and `STATUS_OBJECT_NAME_COLLISION` (`0xc0000035`). Both servers nevertheless created the directory. The replay examined each resulting directory and captured zero QUERY_DIRECTORY requests from either client on disk. The two remaining cases, `TestListSharenames` and `TestContextError`, also reached their checks on disk.

## Live checks beyond disk setup

| Upstream case | Equivalent managed observation |
| --- | --- |
| `TestDirFS` | Both rooted walks reached their starting entry only on memory, with paths `.` and `hello`. Samba returned the expected complete walks. |
| `TestGlobFS` | The literal `hello.txt` matched on memory. All three wildcard results were null, beginning with `hel?o.txt`. All four patterns matched the upstream expectations on Samba. |
| `TestReaddir` | The newly opened directory was empty before and after creating `testFile` on memory. A subsequent positive-count read returned EOF. Samba listed one entry before EOF. |
| `TestFile` | Open name, two write counts, start seek, and the 10-byte sequential read matched on memory. The first handle `stat` rejected the short FILE_ALL_INFORMATION record on its original path despite a successful SMB reply. Samba reached metadata, truncate, end seek, and the three-byte `est` tail. |
| `TestSymlink` | Memory returned `STATUS_NOT_SUPPORTED` (`0xc00000bb`) from FSCTL_SET_REPARSE_POINT. The managed `symlink` path error identified the link, and the placeholder disappeared. This corresponds to the Go test's skip. Samba reached link metadata and readback of the target. Both clients attempted the optional link open, which ended in `STATUS_OBJECT_PATH_NOT_FOUND` on the resolved path. |
| `TestIsXXX` | The exclusive open reported collision and the missing open reported `STATUS_OBJECT_NAME_NOT_FOUND` (`0xc0000034`) on the matched paths. The first failing assertion on memory was the second read-only write succeeding. The expired deadline and canceled create were distinguished after that assertion. Samba denied the second write and cleaned up the file. |
| `TestRename` | The old path returned `STATUS_OBJECT_NAME_NOT_FOUND` and the new path returned `testContent`. Memory and Samba cleaned up the renamed file. |
| `TestChtimes` | Path stat returned the exact requested modification time. Memory left the file under a literal backslash name. Samba removed it during tree cleanup. |
| `TestChmod` | The initial handle `stat` failed on memory before `chmod` could run, with the same response diagnostic as `TestFile`. Samba reached the writable and read-only handle mode checks. |
| `TestListSharenames` | A successful call returned an empty list on both project backends. The first missing name was `IPC$`. Samba exposed `IPC$`, `tmp`, and `tmp2`. |
| `TestServerSideCopy` | Copy returned the expected length and destination contents. Memory left both source and destination as literal backslash names. Samba removed the tree. |
| `TestRemoveAll` | The call succeeded and the top-level memory directory disappeared. The independent root inventory still contained `<root>\hello.txt`, `<root>\hello`, and `<root>\hello\hello.txt`. Samba removed the full nested tree. |
| `TestContextError` | All 39 canceled calls and the three local seeks matched the pinned test's errors and comparable return values. See [the isolated replay](#isolated-testcontexterror-replay) for cleanup and the API differences. |
| `TestGlob` | All five results on memory were null, including the no-match case for which the Go test expected an allocated empty slice. Samba matched the four populated results and the empty result. |

Both clients received `STATUS_NO_MORE_FILES` for all 12 memory directory queries. The two memory handle-stat replies both carried transport status success, and both clients rejected their response format. The ordinary managed client reproduced the recorded first failing operations and returned results without requiring a production fix.

The earlier interop runner already covered successful file I/O, rename, timestamp round trips, chmod, copy, symlinks, share enumeration, glob patterns, and general cancellation on related fixtures. This replay adds the upstream setup and stopping points, including the initial disk collisions, memory enumeration from SMB-created paths, and named cleanup residue. The Samba control checks the later assertions reached with a server that creates nested paths, returns valid handle metadata, and enforces readonly attributes.

The full replay compares memory residue by name and disk residue by the local snapshot. The Go suite defers teardown without inspecting the API return values. The managed replay records its LOGOFF result separately, including the already documented verification error on Go hosts. [Earlier paired client evidence](dialect-matrix.md#results)

## Isolated `TestContextError` replay

The previous live mapping checked only the canceled `Create("aaa")`. The other 13 named cases already had paired live mappings, including their later assertions on Samba. The focused replay adds the rest of `TestContextError` and records the values discarded by the pinned test while retaining its assertions and call order. Both clients use SMB 3.0 with NTLM on disposable shares served by the managed disk host and Samba 4.22.10. The first replay at `c452a86` recorded the exception from `ReadLinkAsync`. The current replay records the target and error from `ReadLinkWithResultAsync`. [Managed checks](../ContextErrorReferenceTests.cs)

| Observation | Result |
| --- | --- |
| Error identity | Five unwrapped context errors, two link errors (`rename` and `symlink` from `aaa` to `bbb`), and 32 path errors. Each had the ordinary canceled cause and a false timeout flag. The exact messages, operation labels and paths matched. |
| Path and operation labels | Share path errors named `aaa`. Handle errors named the empty path after opening `.`. `Create`, `Open`, `OpenFile`, `ReadDir`, `ReadFile` and `WriteFile` reported `open`. `Lstat`, `Stat` and `RemoveAll` reported `stat`. |
| Counts and positions | Both reads and both stream copies returned `0`. The three writes and end-relative seek returned `-1` with their errors. The three beginning-relative seeks succeeded at `0`. |
| Absent values | Whole-file read and both handle directory queries had nil or null results. Both readlink calls returned an empty string with the matching `readlink` path error. |
| Requests and cleanup | The second TCP connection carried no SMB frames. The authenticated connection carried the setup, two mounts, and a single successful root `CREATE`. The canceled calls sent no requests. Both clients received success replies for two tree disconnects and LOGOFF. Managed `DisposeAsync` also sent a successful `CLOSE`. The pinned Go test left the handle for tree teardown. The share snapshots were empty after both runs. |

The live replay uses managed result APIs where they expose the value alongside the error. The existing loopback coverage verifies exception-throwing calls, and the dial tests cover transport ownership and in-flight cancellation. The full named replay retained the recorded outcomes on all four project backends and on Samba. [Offline cancellation](../DeadlineTests.cs) · [Offline dial checks](../DialTransportOwnershipTests.cs)

## Replay

Use .NET 10, Go 1.26.0, and Python 3.12 or later. Add `--samba` to run the ordinary Samba control with Podman. The replay retains the named Go diagnostics, managed observations, SMB reply statuses, and snapshots.

```sh
capture=$(mktemp -d)
python3 tests/Smb.Client.Tests/Reference/run-named-filesystem.py "$capture/results" --samba
```

Use `--context-error` to isolate the cancellation trace on the managed disk example. Add `--samba` to capture the same isolated trace on Samba.

```sh
capture=$(mktemp -d)
python3 tests/Smb.Client.Tests/Reference/run-named-filesystem.py "$capture/results" --context-error --samba
```
