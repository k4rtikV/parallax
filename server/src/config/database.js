import mongoose from 'mongoose';

import User from '../models/User.js';

import Session from '../models/Session.js';

import AuthThrottle from '../models/AuthThrottle.js';

import CryptoDevice from '../models/CryptoDevice.js';
import Conversation from '../models/Conversation.js';
import EncryptedMessage from '../models/EncryptedMessage.js';

mongoose.set('bufferCommands', false);

/* ========================================
   DATABASE INDEX INITIALIZATION
   ======================================== */

async function initializeDatabaseIndexes() {
  await User.createIndexes();

  await Session.createIndexes();

  await AuthThrottle.createIndexes();

  await CryptoDevice.createIndexes();

  await Conversation.createIndexes();
  await EncryptedMessage.createIndexes();

  console.log('Database indexes initialized successfully.');
}

/* ========================================
   DATABASE CONNECTION
   ======================================== */

export async function connectDatabase() {
  const uri = process.env.MONGODB_URI;

  const dbName = process.env.MONGODB_DB_NAME;

  if (!uri || !dbName) {
    throw new Error('Missing MongoDB configuration.');
  }

  try {
    await mongoose.connect(uri, {
      dbName,

      maxPoolSize: 10,

      minPoolSize: 0,

      serverSelectionTimeoutMS: 10000,

      autoIndex: false,

      autoCreate: false,
    });

    console.log('MongoDB connected successfully.');

    await initializeDatabaseIndexes();
  } catch (error) {
    try {
      await mongoose.disconnect();
    } catch {
      console.error('MongoDB cleanup failed.');
    }

    throw error;
  }
}

/* ========================================
   DATABASE DISCONNECTION
   ======================================== */

export async function disconnectDatabase() {
  await mongoose.disconnect();
}

/* ========================================
   CONNECTION STATUS
   ======================================== */

export function isDatabaseConnected() {
  return mongoose.connection.readyState === 1;
}

/* ========================================
   CONNECTION LIFECYCLE EVENTS
   ======================================== */

mongoose.connection.on(
  'disconnected',

  () => {
    console.warn('MongoDB disconnected.');
  },
);

mongoose.connection.on(
  'reconnected',

  () => {
    console.log('MongoDB reconnected.');
  },
);

mongoose.connection.on(
  'error',

  () => {
    console.error('MongoDB connection error.');
  },
);
