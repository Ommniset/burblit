const Database = require('better-sqlite3');

const db = new Database('data/burblit.db', { readonly: true });

const rows = db
  .prepare(
    `SELECT id, sender, recipient, payload, header, created_at
     FROM EncryptedMessages
     ORDER BY id ASC`
  )
  .all();

if (rows.length === 0) {
  console.log('EncryptedMessages is empty: every queued message has been delivered.');
  process.exit(0);
}

console.log(`EncryptedMessages holds ${rows.length} undelivered message(s).\n`);

for (const row of rows) {
  console.log(`id        ${row.id}`);
  console.log(`from      ${row.sender}`);
  console.log(`to        ${row.recipient}`);
  console.log(`queued    ${new Date(row.created_at).toISOString()}`);
  console.log(`payload   ${row.payload}`);
  console.log(`header    ${row.header ?? '(none)'}`);
  console.log('');
}

db.close();