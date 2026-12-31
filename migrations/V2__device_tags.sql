ALTER TABLE devices ADD COLUMN tags TEXT NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS idx_devices_last_seen ON devices(last_seen);
INSERT OR IGNORE INTO scan_profiles(name,description,settings_json) VALUES
('Basic','Common administration and web services','{"ports":[22,53,80,443]}'),
('Infrastructure','Common infrastructure services','{"ports":[22,53,80,443,445,3389]}'),
('Web Services','HTTP and alternate web services','{"ports":[80,443,8000,8080,8443]}');
