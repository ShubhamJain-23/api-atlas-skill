const express = require('express');
const ordersRouter = require('./orders');
const { requireAuth, requireRole } = require('../middleware/auth');

const router = express.Router();

router.post('/', (req, res) => {
  const { email, name } = req.body;
  res.status(201).json({ id: 1, email, name });
});

router.get('/:id', requireAuth, (req, res) => {
  res.json({ id: req.params.id });
});

router.delete('/:id', requireAuth, requireRole('admin'), (req, res) => {
  res.status(204).send();
});

router.use('/:id/orders', requireAuth, ordersRouter);

module.exports = router;
