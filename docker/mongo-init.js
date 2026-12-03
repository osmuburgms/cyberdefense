const applicationDatabase = db.getSiblingDB("cyberdefense");
applicationDatabase.createUser({
  user: "cyberdefense",
  pwd: process.env.IPS_MONGO_PASSWORD,
  roles: [{ role: "readWrite", db: "cyberdefense" }],
});
