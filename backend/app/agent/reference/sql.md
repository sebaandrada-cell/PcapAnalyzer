# Database logins and errors (SQL Server, MySQL, PostgreSQL)

The capture gives the **error number** and, at most, **how** the client tried to log in. It
never gives the account, and the server keeps the precise reason for its own log. Say what
was refused; name the reason only when the capture shows it.

## SQL Server (TDS, TCP 1433 or a dynamic port)

Packet types (`tds.type`): 18 pre-login, 16 LOGIN7, 17 SSPI message, 4 response, 1 batch,
3 RPC. The login packet is encrypted even when the rest of the session is not, unless the
server announced "encryption not supported" (`tds.prelogin.option.encryption == 2`), so in
most captures LOGIN7 is not readable and `frame.protocols` shows `tls` after the pre-login.

How the client logs in, when LOGIN7 is readable:
- `tds.7login.option_flags2 & 0x80` set (fIntSecurity): **Windows authentication**. The
  packet carries an SSPI blob and `frame.protocols` ends in `spnego`, `ntlmssp` or
  `kerberos`. Which of the two (Kerberos or NTLM) only that last layer tells.
- bit clear: **SQL Server authentication**, a user and a password kept in SQL Server itself.
  Kerberos, NTLM, SPNs and domain trusts play no part in it.
- The overview already states it in the issue (`evidence.login_method`: `sql`, `windows`,
  `mixed`; absent when the login is not readable). If it is absent, do not guess: both
  remain possible and the report must say so.
- A layer that tshark flags as malformed or "Unknown header" is a failed dissection, not
  proof that the protocol is in use.

Login errors (`tds.error.number`, in a type 4 response):
- **18456** Login failed. Generic on purpose: the client always gets state 1, and the real
  state is only in the SQL Server error log (2/5 unknown user, 6 Windows name used with SQL
  authentication, 7 disabled login and wrong password, 8 wrong password, 11/12 valid login
  without access to the server, 18 password must change, 38/46 database not found, 58 SQL
  login on a server set to Windows authentication only). It does not by itself mean
  "wrong password" and it says nothing about Kerberos or NTLM.
- **18452** The login is from an untrusted domain and cannot be used with integrated
  authentication: a Windows principal the server cannot validate, or a SQL login against a
  server that only accepts Windows authentication.
- **4060** cannot open the requested database. **18470** account disabled. **18486** locked
  out. **18487** password expired. **18488** password must be changed.

What to ask for when the reason is not in the capture: the 18456 line of the SQL Server
error log at that time (it gives the state and the client address), and the authentication
part of the connection string (`Integrated Security` / `Trusted_Connection` versus
`User ID`), without the password.

## MySQL and PostgreSQL

- MySQL `mysql.error_code`: 1045 access denied (user or password; the message says whether a
  password was sent, the capture does not), 1698 access denied by the authentication plugin,
  1130 host not allowed, 1129 host blocked after many failed connections, 1044/1049 database
  denied or unknown, 1040 too many connections.
- PostgreSQL `pgsql.code` (SQLSTATE): 28P01 wrong password, 28000 no matching `pg_hba.conf`
  rule or role not allowed, 3D000 database does not exist, 53300 too many connections,
  57P03 the server is starting up.

## Server trouble seen as SQL errors

Deadlocks and lock timeouts (SQL Server 1205/1222, MySQL 1205/1213, PostgreSQL 40P01/55P03),
no space (9002/1105, 1021/1114, 53100) and no free connections are the database's own
business: the network delivered the question and the answer.
