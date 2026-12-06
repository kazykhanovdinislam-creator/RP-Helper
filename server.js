const express = require('express');
const cookieParser = require('cookie-parser');
const crypto = require('crypto');
const path = require('path');
const app = express();

app.use(express.json());
app.use(cookieParser());
app.use(express.static(path.join(__dirname, 'public')));

// ===== ГЕНЕРАЦИЯ 100 КЛЮЧЕЙ =====
// Формат: AA-00A-000-AAA-0
function generateKey() {
  const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
  const digits = '0123456789';
  const rand = (str, len) => Array.from({length: len}, () => str[Math.floor(Math.random() * str.length)]).join('');
  
  return `${rand(chars, 2)}-${rand(digits, 2)}${rand(chars, 1)}-${rand(digits, 3)}-${rand(chars, 3)}-${rand(digits, 1)}`;
}

// Генерируем 100 ключей при старте
const validKeys = new Set();
for (let i = 0; i < 100; i++) {
  validKeys.add(generateKey());
}

// Выводим ключи в консоль (ты увидишь их в логах Render)
console.log('=== СГЕНЕРИРОВАННЫЕ КЛЮЧИ ===');
Array.from(validKeys).forEach((key, index) => {
  console.log(`${index + 1}. ${key}`);
});
console.log('=============================');

// ===== МАРШРУТЫ =====

// 1. Проверка статуса входа (по куки)
app.get('/api/check-auth', (req, res) => {
  const session = req.cookies.session;
  if (session) {
    res.json({ authenticated: true, key: session });
  } else {
    res.json({ authenticated: false });
  }
});

// 2. Активация ключа
app.post('/api/login', (req, res) => {
  const { key } = req.body;
  
  if (!key) return res.status(400).json({ error: 'Введите ключ' });

  // Проверяем, есть ли такой ключ в базе
  if (validKeys.has(key)) {
    // Ключ действителен! Удаляем его из базы (одноразовый)
    validKeys.delete(key);
    
    // Сохраняем в куки (навсегда)
    res.cookie('session', key, { maxAge: 365 * 24 * 60 * 60 * 1000, httpOnly: false });
    
    res.json({ success: true, message: 'Ключ активирован' });
  } else {
    res.status(401).json({ error: 'Неверный или уже использованный ключ' });
  }
});

// 3. Выход (сброс куки)
app.post('/api/logout', (req, res) => {
  res.clearCookie('session');
  res.json({ success: true });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Сервер запущен на порту ${PORT}`));
