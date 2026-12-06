-- Read-only snapshot. Use a fresh TCP session: resumed sessions can omit KEX.
SELECT @@version AS mysql_version, @@hostname AS server_name, @@port AS port;
SELECT VARIABLE_NAME, VARIABLE_VALUE
FROM performance_schema.global_status
WHERE LOWER(VARIABLE_NAME) = 'tls_library_version';
SELECT VARIABLE_NAME, VARIABLE_VALUE
FROM performance_schema.global_variables
WHERE LOWER(VARIABLE_NAME) IN (
  'tls_version','force_pqc','use_pqc_sign','tls_kex',
  'admin_force_pqc','admin_use_pqc_sign','admin_tls_kex',
  'replication_force_pqc','replication_use_pqc_sign','replication_tls_kex',
  'group_replication_force_pqc','group_replication_use_pqc_sign','group_replication_tls_kex',
  'mysqlx_force_pqc','mysqlx_use_pqc_sign','mysqlx_tls_kex'
)
ORDER BY VARIABLE_NAME;
SELECT CHANNEL, PROPERTY, VALUE
FROM performance_schema.tls_channel_status
WHERE CHANNEL = 'mysql_main'
  AND LOWER(PROPERTY) IN ('enabled','force_pqc','tls_kex','use_pqc_sign');
SELECT VARIABLE_NAME, VARIABLE_VALUE
FROM performance_schema.session_status
WHERE LOWER(VARIABLE_NAME) IN (
  'ssl_version','ssl_cipher','tls_key_exchange_algorithm','tls_sign_algorithm'
)
ORDER BY VARIABLE_NAME;
SELECT COUNT(*) AS async_replication_channels
FROM performance_schema.replication_connection_configuration;
