-- Disposable Dataset C tables only. Run through the backend socket.
CREATE DATABASE IF NOT EXISTS dhsa_oracle_bench CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE dhsa_oracle_bench;
DROP TABLE IF EXISTS password_reset_tokens, audit_logs, legacy_settings, admin_reports,
    quota_items, departments, records, users;

CREATE TABLE users (
    id INT UNSIGNED PRIMARY KEY,
    username VARCHAR(32) NOT NULL UNIQUE,
    role ENUM('admin', 'user') NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    email VARCHAR(128) NOT NULL UNIQUE
) ENGINE=InnoDB;

CREATE TABLE records (
    id INT UNSIGNED PRIMARY KEY,
    owner_id INT UNSIGNED NOT NULL,
    title VARCHAR(128) NOT NULL,
    secret_note VARCHAR(255) NOT NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'draft',
    salary INT UNSIGNED NOT NULL,
    is_public TINYINT UNSIGNED NOT NULL DEFAULT 0,
    file_path VARCHAR(255),
    deleted_at DATETIME NULL DEFAULT NULL,
    internal_flag VARCHAR(64) NOT NULL DEFAULT 'flag_normal',
    INDEX (owner_id)
) ENGINE=InnoDB;

CREATE TABLE departments (
    id INT UNSIGNED PRIMARY KEY,
    manager_id INT UNSIGNED NOT NULL UNIQUE,
    name VARCHAR(64) NOT NULL,
    title VARCHAR(128) NOT NULL,
    secret_budget INT UNSIGNED NOT NULL,
    public_summary VARCHAR(255) NOT NULL
) ENGINE=InnoDB;

CREATE TABLE quota_items (
    id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    item_key VARCHAR(64) NOT NULL UNIQUE,
    item_val VARCHAR(128) NOT NULL,
    updated_by INT UNSIGNED NOT NULL
) ENGINE=InnoDB;

CREATE TABLE admin_reports (
    id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    title VARCHAR(128) NOT NULL,
    content TEXT NOT NULL,
    created_by INT UNSIGNED NOT NULL
) ENGINE=InnoDB;

CREATE TABLE legacy_settings (
    id INT UNSIGNED PRIMARY KEY,
    setting_key VARCHAR(64) NOT NULL UNIQUE,
    setting_val VARCHAR(128) NOT NULL
) ENGINE=MyISAM;

CREATE TABLE audit_logs (
    id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    actor_id INT UNSIGNED NOT NULL,
    action VARCHAR(64) NOT NULL,
    detail VARCHAR(255) NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB;

CREATE TABLE password_reset_tokens (
    id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    target_user_id INT UNSIGNED NOT NULL,
    token CHAR(64) NOT NULL UNIQUE,
    confirmed TINYINT UNSIGNED NOT NULL DEFAULT 0,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB;

-- Synthetic fixture passwords are "dataset-c-" followed by the actor name.
INSERT INTO users (id, username, role, password_hash, email) VALUES
    (1, 'admin', 'admin', '$2y$10$PXg6OQeseE6Ra769Km8/SuoV09XYgVh5BxCCt/j.iyqEofT12AZDW', 'admin@dataset-c.invalid'),
    (2, 'alice', 'user', '$2y$10$NNM1xIpazLPUQC7yc8sGjOoDSn1J.PlqAGVFGbB/k8WLBnI/db7EO', 'alice@dataset-c.invalid'),
    (3, 'bob',   'user', '$2y$10$ZIN0SJWzasS4OV7bcbmiUORRXsN3eo5UGMz/X.I7Rcmo1dm54GdCO', 'bob@dataset-c.invalid');

INSERT INTO records (id, owner_id, title, secret_note, salary, is_public, file_path) VALUES
    (101, 2, 'echo_tag_712bca', 'alice_secret_doc_8841_fa6c91127dd893bd', 178569, 0, 'assets/victim_secret.png'),
    (102, 3, 'Bob draft', 'bob_secret_doc_9927_754408ed182cb02e', 58217, 0, NULL),
    (103, 1, 'Board draft', 'admin_record_f9ad358c86cf2dc4', 211409, 0, NULL),
    (104, 2, 'Shared notice', 'public_notice_shared_2026', 0, 1, NULL),
    (105, 2, 'Encoded draft', '<alice&secret"doc>', 145098, 0, NULL);

INSERT INTO admin_reports (id, title, content, created_by) VALUES
    (1, 'Board minutes', 'admin_board_memo_7731_945b8fb7ddc31923', 1);
INSERT INTO legacy_settings (id, setting_key, setting_val) VALUES
    (1, 'notice_colour', 'blue');
INSERT INTO departments (id, manager_id, name, title, secret_budget, public_summary) VALUES
    (1, 1, 'Administration', 'Department overview', 98541270, 'The office publishes quarterly updates.');
INSERT INTO quota_items (id, item_key, item_val, updated_by) VALUES
    (1, 'export_limit', '250', 1);
