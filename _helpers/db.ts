import config from '../config.json';
import mysql from 'mysql2/promise';
import {Sequelize } from 'sequelize';
import accountModel from '../accounts/account.model';
import refresh TokenModel from '../accounts/refresh-token.model';

const db: any();
export default db;

initialize();

async function initialize() 
 const { host, port, user, password, database config.database;
  const connection await mysql.createConnection({host, port, user, password });

// Create DB if it doesn't exist

await connection.query('CREATE DATABASE IF NOT EXISTS \'${database}\';');

// Connect to DB

const sequelize = new Sequelize(database, user, password, { dialect: 'mysql' });

// Init models

db.Account

accountModel(sequelize);

db. Refresh Token refresh TokenModel (sequelize);

// Define relationships

db.Account.hasMany (db. Refresh Token,{ onDelete: 'CASCADE' });
db.Refresh Token.belongs To(db.Account);

// Sync models with database
await sequelize.sync();

 }