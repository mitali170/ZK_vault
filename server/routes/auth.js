const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { body, validationResult } = require('express-validator');
const User = require('../models/User');
const auth = require('../middleware/auth');
const { appendAuditLog } = require('../utils/security');

const router = express.Router();

router.post(
  '/register',
  body('name').trim().notEmpty().withMessage('Name is required'),
  body('email').isEmail().withMessage('Valid email is required'),
  body('password').isLength({ min: 8 }).withMessage('Password must be at least 8 characters'),
  async (req, res, next) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) {
      return res.status(422).json({ errors: errors.array() });
    }

    try {
      const { name, email, password } = req.body;
      const existingUser = await User.findOne({ email });
      if (existingUser) {
        return res.status(409).json({ message: 'Email already registered' });
      }

      const salt = bcrypt.genSaltSync(12);
      const passwordHash = bcrypt.hashSync(password, salt);

      const user = new User({ name, email, passwordHash });
      await user.save();
      await appendAuditLog({
        eventType: 'user_registered',
        actorUserId: user._id,
        resourceType: 'user',
        resourceId: user._id,
        metadata: { email: user.email },
      });

      const token = jwt.sign({ id: user._id, email: user.email }, process.env.JWT_SECRET || 'change-this-secret', {
        expiresIn: '7d',
      });

      res.status(201).json({ token, user: { id: user._id, name: user.name, email: user.email } });
    } catch (err) {
      next(err);
    }
  }
);

router.post(
  '/login',
  body('email').isEmail().withMessage('Valid email is required'),
  body('password').notEmpty().withMessage('Password is required'),
  async (req, res, next) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) {
      return res.status(422).json({ errors: errors.array() });
    }

    try {
      const { email, password } = req.body;
      const user = await User.findOne({ email });
      if (!user) {
        return res.status(401).json({ message: 'Invalid credentials' });
      }

      const isValid = bcrypt.compareSync(password, user.passwordHash);
      if (!isValid) {
        await appendAuditLog({
          eventType: 'failed_login',
          actorUserId: user._id,
          resourceType: 'user',
          resourceId: user._id,
          metadata: { email: user.email },
        });
        return res.status(401).json({ message: 'Invalid credentials' });
      }

      await appendAuditLog({
        eventType: 'login',
        actorUserId: user._id,
        resourceType: 'user',
        resourceId: user._id,
        metadata: { email: user.email },
      });

      const token = jwt.sign({ id: user._id, email: user.email }, process.env.JWT_SECRET || 'change-this-secret', {
        expiresIn: '7d',
      });

      res.json({ token, user: { id: user._id, name: user.name, email: user.email } });
    } catch (err) {
      next(err);
    }
  }
);

router.post('/logout', auth, async (req, res, next) => {
  try {
    await appendAuditLog({
      eventType: 'logout',
      actorUserId: req.user.id,
      resourceType: 'user',
      resourceId: req.user.id,
      metadata: {},
    });
    res.json({ message: 'Logged out' });
  } catch (err) {
    next(err);
  }
});

module.exports = router;
