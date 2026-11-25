const mongoose = require('mongoose');

const auditLogSchema = new mongoose.Schema({
  sequence: { type: Number, required: true, unique: true, index: true },
  eventType: { type: String, required: true, index: true },
  actorUserId: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
  resourceType: { type: String },
  resourceId: { type: mongoose.Schema.Types.ObjectId },
  metadata: { type: mongoose.Schema.Types.Mixed, default: {} },
  timestamp: { type: Date, required: true },
  previousHash: { type: String, required: true },
  currentHash: { type: String, required: true },
});

module.exports = mongoose.model('AuditLog', auditLogSchema);
