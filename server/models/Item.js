const mongoose = require('mongoose');

const itemSchema = new mongoose.Schema({
  userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  title: { type: String, required: true, trim: true },
  category: { type: String, required: true, trim: true },
  encryptedData: { type: String, required: true },
  iv: { type: String, required: true },
  wrappedKey: { type: String, required: true },
  keyIv: { type: String, required: true },
  keySalt: { type: String, required: true },
  fileHash: { type: String, required: true, index: true },
  originalFileName: { type: String, required: true, trim: true },
  mimeType: { type: String, default: 'application/octet-stream' },
  size: { type: Number, required: true },
  encryptedSize: { type: Number, required: true },
  kind: { type: String, enum: ['secret', 'file'], default: 'secret' },
  deletedAt: { type: Date },
  createdAt: { type: Date, default: Date.now },
});

module.exports = mongoose.model('Item', itemSchema);
