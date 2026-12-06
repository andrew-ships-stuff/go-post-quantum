-- Metadata-only local audit account. The Compose port binds to 127.0.0.1.
CREATE USER IF NOT EXISTS 'crypto_audit'@'%' IDENTIFIED BY 'local-demo-only' REQUIRE SSL;
GRANT SELECT ON performance_schema.global_variables TO 'crypto_audit'@'%';
GRANT SELECT ON performance_schema.global_status TO 'crypto_audit'@'%';
GRANT SELECT ON performance_schema.session_status TO 'crypto_audit'@'%';
GRANT SELECT ON performance_schema.tls_channel_status TO 'crypto_audit'@'%';
GRANT SELECT ON performance_schema.replication_connection_configuration TO 'crypto_audit'@'%';
