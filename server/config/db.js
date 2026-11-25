const mongoose = require('mongoose');

const connectDatabase = async () => {
  const uri = process.env.MONGO_URI;

  if (!uri) {
    console.error(
      'MONGO_URI is not set. Add your MongoDB Atlas connection string to server/.env'
    );
    process.exit(1);
  }

  try {
    // useNewUrlParser / useUnifiedTopology are no longer needed in Mongoose 7+,
    // they are always on and passing them just triggers deprecation noise.
    await mongoose.connect(uri, {
      serverSelectionTimeoutMS: 10000, // fail fast if Atlas can't be reached
    });
    console.log(`MongoDB connected: ${mongoose.connection.host}`);
  } catch (error) {
    console.error('MongoDB connection failed:', error.message);
    process.exit(1);
  }

  // Keep the process aware of connection health after the initial connect
  mongoose.connection.on('error', (err) => {
    console.error('MongoDB connection error:', err.message);
  });

  mongoose.connection.on('disconnected', () => {
    console.warn('MongoDB disconnected');
  });
};

module.exports = connectDatabase;
