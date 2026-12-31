# Rules

Who needs this: an invented customer.

1. Only VMs where `managed_by` is `cleanup-bot`.
2. Only when `expires` is before today. Today itself is still allowed.
3. Never production, however it is written.
4. If a field is missing or empty, keep the VM.
5. If there are more VMs than the limit, stop with an error.
6. Without `--apply`, change nothing.
