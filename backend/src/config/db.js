const mongoose = require('mongoose');

let connectionPromise = null;

const connectDB = async () => {
  // Reuse existing connection on warm serverless invocations (e.g. Vercel)
  if (mongoose.connection.readyState === 1) {
    return mongoose.connection;
  }
  // Cache in-flight connection promise so concurrent cold starts do not open duplicate sockets
  if (!connectionPromise) {
    connectionPromise = mongoose
      .connect(process.env.MONGODB_URI, {
        serverSelectionTimeoutMS: 10000,
      })
      .then((conn) => {
        console.log(`✅ MongoDB Connected: ${conn.connection.host}`);
        return conn.connection;
      })
      .catch((error) => {
        connectionPromise = null;
        console.error(`❌ MongoDB Connection Error: ${error.message}`);
        if (!process.env.VERCEL) {
          process.exit(1);
        }
        throw error;
      });
  }
  return connectionPromise;
};

module.exports = connectDB;
