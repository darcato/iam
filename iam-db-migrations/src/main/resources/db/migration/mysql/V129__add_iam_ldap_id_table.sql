CREATE TABLE iam_ldap_id (
  ID BIGINT AUTO_INCREMENT NOT NULL,
  account_id BIGINT NOT NULL,
  provider VARCHAR(256) NOT NULL,
  subject VARCHAR(256) NOT NULL,
  PRIMARY KEY (ID),
  CONSTRAINT UK_iam_ldap_id_provider_subject UNIQUE (provider, subject)
);

ALTER TABLE iam_ldap_id ADD CONSTRAINT FK_iam_ldap_id_account_id FOREIGN KEY (account_id) REFERENCES iam_account (ID) ON DELETE CASCADE;
