/**
 * Utility script to generate a bcrypt hash for ADMIN_PASSWORD_HASH in .env.
 * Usage: node scripts/hash-admin-password.js "YourStrongAdminPassword"
 */
const bcrypt = require('bcryptjs');

const password = process.argv[2];

if (!password || password.length < 12) {
  console.error('Usage: node scripts/hash-admin-password.js "<password-min-12-chars>"');
  process.exit(1);
}

const saltRounds = 12;
bcrypt.hash(password, saltRounds).then((hash) => {
  console.log('\nAdd this to your backend/.env file:');
  console.log(`ADMIN_PASSWORD_HASH=${hash}\n`);
});
