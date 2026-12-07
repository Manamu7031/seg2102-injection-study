db = db.getSiblingDB("seg2102");

// Application read-write user (for L0-L2)
db.createUser({
  user: "app_rw",
  pwd: "AppRw123",
  roles: [{ role: "readWrite", db: "seg2102" }]
});

// Custom role for L3: find only on users, find+update only on users_emails
db.createRole({
  role: "app_l3_role",
  privileges: [
    { resource: { db: "seg2102", collection: "users" }, actions: ["find"] },
    { resource: { db: "seg2102", collection: "users_emails" }, actions: ["find", "update"] }
  ],
  roles: []
});

// Least-privilege user (for L3)
db.createUser({
  user: "app_ro",
  pwd: "AppRo123",
  roles: [{ role: "app_l3_role", db: "seg2102" }]
});

// Main collection: users
db.createCollection("users");
db.users.insertMany([
  { id: 1, username: "admin", password: "hash_admin_secret_999", email: "admin@seg2102.local", role: "admin" },
  { id: 2, username: "alice", password: "hash_alice_pass_123", email: "alice@seg2102.local", role: "user" },
  { id: 3, username: "bob", password: "hash_bob_pass_456", email: "bob@seg2102.local", role: "user" },
  { id: 4, username: "O'Brien", password: "hash_obrien_pass_789", email: "obrien@seg2102.local", role: "user" }
]);

// Collection for L3 email updates: users_emails (separated collection without role field)
db.createCollection("users_emails");
db.users_emails.insertMany([
  { id: 1, username: "admin", email: "admin@seg2102.local" },
  { id: 2, username: "alice", email: "alice@seg2102.local" },
  { id: 3, username: "bob", email: "bob@seg2102.local" },
  { id: 4, username: "O'Brien", email: "obrien@seg2102.local" }
]);

// Integrity verification collection: users_integrity ($jsonSchema validation)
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
