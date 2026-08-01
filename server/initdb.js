'use strict';
const D = require('./db');

const ADMIN_USER = process.env.CSPT_ADMIN_USER || 'admin';
const ADMIN_PASS = process.env.CSPT_ADMIN_PASS || 'admin12345';

if (!D.getUserByName(ADMIN_USER)) {
  D.createUser(ADMIN_USER, ADMIN_PASS, 1);
  console.log(`Seeded admin: ${ADMIN_USER} / ${ADMIN_PASS}  (change in production)`);
} else {
  console.log(`Admin "${ADMIN_USER}" already exists.`);
}
console.log('Database ready.');
