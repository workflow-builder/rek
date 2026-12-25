---
name: file-upload-review
description: Review upload validation and exposure using inert files and operator-owned content.
phase: testing
---
Preconditions: uploads are explicitly allowed and the destination is an owned test area.

Procedure:
1. Document accepted types, size limits, storage location and retrieval behavior.
2. Use a tiny inert text file with a unique marker. State-changing uploads always require human approval.
3. Check content-type and extension handling without executable content, polyglots, archives, path traversal or parser exploitation.
4. Record the upload response and retrieved inert content as evidence when exposure is demonstrated.
5. Remove test content if an approved delete flow exists; otherwise disclose its exact location to the operator.

Never upload a web shell, executable, malware, active script, decompression bomb, or content intended for another user.
