# Coordinator maintainer

Own target/binding validation, durable journals, lane serialization and Ghidra publication.
Ghidra owns merge/refresh semantics; the coordinator orchestrates its native engine and
preserves checkout ancestry/change sets. Do not expand legacy scalar merge rules, maintain
an alternative object merger or auto-select a native conflict winner. Follow the accepted
[native merge ownership](../DESIGN.md#native-merge-ownership) boundary.
Read DESIGN and the skill recovery reference. Persist before acknowledgment or remote writes.
Keep every uncertain stage observable and recoverable. Settling a native step as "not sent"
relies on its journal preceding every server call and on one owner process per profile: writer
liveness comes from this owner's tracked services and every other process record's proved exit. Check an operation's own result, not just HTTP
success; do not re-prove what Ghidra reports by reading the database again. A batch is staged, not an atomic group of MCP calls. Verify each remote
binding by PID, endpoint, repository/path, SHA and language/compiler/image base. Keep two EXEs
with equal names isolated. Use offline fault-injection tests; real acceptance must own its fixtures.
