const express = require('express');
const router = express.Router({ mergeParams: true });

router.get('/', (req, res) => {
  res.json([]);
});

router.post('/', (req, res) => {
  const { item, qty } = req.body;
  res.status(201).json({ orderId: 10, item, qty });
});

router.get('/:orderId', (req, res) => {
  res.json({ orderId: req.params.orderId });
});

module.exports = router;
