# vdb-mysql-daemon

This is not a daemon: it is a Go library that runs inside the product's process and starts nothing. MariaDB uses it too.

It holds the login relay, the socket for `vdb.so`, and VDB's rules for privileges and schema changes. It contains no SQL, imports nothing else of VDB, and only the products import it.
