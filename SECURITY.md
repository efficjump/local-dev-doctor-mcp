# Security policy

Local Dev Doctor reads bounded project configuration and can execute a discovered command only after
returning its exact plan and receiving a matching one-time token. Long-running and workspace-writing
candidates require separate explicit approvals. Commands use argv, minimal environment inheritance,
process-group timeout cleanup, output limits, and redaction.

The server never stores environment values and never installs dependencies or edits project files.
It is not an operating-system sandbox. Diagnose untrusted projects in a disposable container or VM.

Use GitHub private vulnerability reporting after publication. Before publication, report issues
privately with reproduction steps and impact.
