const { Pool } = require("pg");

const pool = new Pool({
    host: 'localhost',
    user: 'postgres',
    port: 5432,
    password: '663686',
    database: 'softjobs',
    allowExitOnIdle: true
});

module.exports = pool;