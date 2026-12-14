const express = require('express');
const usersRouter = require('./routes/users');

const app = express();
app.use(express.json());

app.post('/api/auth/login', (req, res) => {
  const { email, password } = req.body;
  res.status(200).json({ token: 'tok', email });
});

app.use('/api/users', usersRouter);

module.exports = app;
