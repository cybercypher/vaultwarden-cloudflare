-- Who reaches what in an organization, directly or through a group.
-- Every permission check reads these two views, so the rules live in one place.

-- Confirmed members who see everything in an organization.
DROP VIEW IF EXISTS org_full_access;
CREATE VIEW org_full_access AS
SELECT uo.user_uuid, uo.org_uuid
FROM users_organizations uo
WHERE uo.status = 2
  AND (uo.atype IN (0, 1) OR uo.access_all = 1 OR EXISTS (
        SELECT 1 FROM groups_users gu JOIN groups g ON g.uuid = gu.groups_uuid
        WHERE gu.users_organizations_uuid = uo.uuid AND g.organizations_uuid = uo.org_uuid AND g.access_all = 1));

-- Collections assigned to a user. With several assignments the most permissive one wins.
DROP VIEW IF EXISTS effective_collections;
CREATE VIEW effective_collections AS
SELECT user_uuid, collection_uuid,
       MIN(read_only) AS read_only, MIN(hide_passwords) AS hide_passwords, MAX(manage) AS manage
FROM (
    SELECT user_uuid, collection_uuid, read_only, hide_passwords, manage FROM users_collections
    UNION ALL
    SELECT uo.user_uuid, cg.collections_uuid, cg.read_only, cg.hide_passwords, cg.manage
    FROM collections_groups cg
    JOIN groups g ON g.uuid = cg.groups_uuid
    JOIN groups_users gu ON gu.groups_uuid = g.uuid
    JOIN users_organizations uo ON uo.uuid = gu.users_organizations_uuid AND uo.org_uuid = g.organizations_uuid
)
GROUP BY user_uuid, collection_uuid;

CREATE INDEX IF NOT EXISTS idx_groups_organization ON groups(organizations_uuid);
CREATE INDEX IF NOT EXISTS idx_groups_users_member ON groups_users(users_organizations_uuid);
CREATE INDEX IF NOT EXISTS idx_event_date ON event(event_date);
