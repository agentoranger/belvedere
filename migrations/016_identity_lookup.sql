-- A directory sync and a sign-in look for the same person in the other
-- directory, by the security identifier of the Active Directory account and
-- by the user principal name. Each lookup reads one of these indexes; without
-- them it reads every identity, once for every person a directory lists. An
-- identity without the value is in neither index, because an empty value
-- matches nobody.
CREATE INDEX user_identity_sid ON user_identity (sid) WHERE sid <> '';
CREATE INDEX user_identity_upn ON user_identity (upn) WHERE upn <> '';
