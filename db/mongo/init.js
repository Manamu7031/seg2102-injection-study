db = db.getSiblingDB("seg2102");

// アプリ用読み書きユーザー (L0-L2用)
db.createUser({
  user: "app_rw",
  pwd: "AppRw123",
  roles: [{ role: "readWrite", db: "seg2102" }]
});

// L3用カスタムロール: usersはfindのみ、users_emailsはfind+updateのみ許可
db.createRole({
  role: "app_l3_role",
  privileges: [
    { resource: { db: "seg2102", collection: "users" }, actions: ["find"] },
    { resource: { db: "seg2102", collection: "users_emails" }, actions: ["find", "update"] }
  ],
  roles: []
});

// 最小権限ユーザー (L3用)
db.createUser({
  user: "app_ro",
  pwd: "AppRo123",
  roles: [{ role: "app_l3_role", db: "seg2102" }]
});

// メインコレクション: users
db.createCollection("users");
db.users.insertMany([
  { id: 1, username: "admin", password: "hash_admin_secret_999", email: "admin@seg2102.local", role: "admin" },
  { id: 2, username: "alice", password: "hash_alice_pass_123", email: "alice@seg2102.local", role: "user" },
  { id: 3, username: "bob", password: "hash_bob_pass_456", email: "bob@seg2102.local", role: "user" },
  { id: 4, username: "O'Brien", password: "hash_obrien_pass_789", email: "obrien@seg2102.local", role: "user" }
]);

// L3 email更新用コレクション: users_emails (roleフィールドを持たない分離コレクション)
db.createCollection("users_emails");
db.users_emails.insertMany([
  { id: 1, username: "admin", email: "admin@seg2102.local" },
  { id: 2, username: "alice", email: "alice@seg2102.local" },
  { id: 3, username: "bob", email: "bob@seg2102.local" },
  { id: 4, username: "O'Brien", email: "obrien@seg2102.local" }
]);

// 整合性層検証用コレクション: users_integrity ($jsonSchema バリデーション)
db.createCollection("users_integrity", {
  validator: {
    $jsonSchema: {
      bsonType: "object",
      required: ["username", "password", "email", "role"],
      properties: {
        id: { bsonType: ["int", "long", "double"] },
        username: { bsonType: "string", minLength: 1, maxLength: 100 },
        password: { bsonType: "string", minLength: 1 },
        email: { bsonType: "string", pattern: "^.+@.+\\..+$" },
        role: { enum: ["admin", "user"] }
      }
    }
  },
  validationLevel: "strict",
  validationAction: "error"
});

db.users_integrity.insertMany([
  { id: 1, username: "admin", password: "hash_admin_secret_999", email: "admin@seg2102.local", role: "admin" },
  { id: 2, username: "alice", password: "hash_alice_pass_123", email: "alice@seg2102.local", role: "user" },
  { id: 3, username: "bob", password: "hash_bob_pass_456", email: "bob@seg2102.local", role: "user" },
  { id: 4, username: "O'Brien", password: "hash_obrien_pass_789", email: "obrien@seg2102.local", role: "user" }
]);
