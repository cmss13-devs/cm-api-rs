-- Upgrade a broker with the launch ticket extension. Run once, offline.
-- Old rows must be bound to a verified Authentik UUID by an operator.
ALTER TABLE ss14_identities
    ADD cm_user_id VARCHAR(36) UNIQUE,
    ADD user_name VARCHAR(32),
    ADD profile_created_at TIMESTAMP NULL,
    ADD pending_user_id VARCHAR(36) UNIQUE,
    ADD suspended BOOLEAN NOT NULL DEFAULT FALSE,
    ADD last_login_at TIMESTAMP NULL,
    ADD next_check_at TIMESTAMP NULL,
    ADD INDEX idx_refresh (next_check_at),
    ADD INDEX idx_user_name (user_name);

CREATE TABLE ss14_name_history (
    ss14_user_id VARCHAR(36) NOT NULL,
    old_name VARCHAR(32) NOT NULL,
    changed_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_alias (ss14_user_id, changed_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
