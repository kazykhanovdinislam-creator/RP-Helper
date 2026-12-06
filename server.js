const express = require('express');
const cookieParser = require('cookie-parser');
const fs = require('fs');
const path = require('path');
const app = express();

app.use(express.json());
app.use(cookieParser());
app.use(express.static(path.join(__dirname, 'public')));

const USED_KEYS_FILE = path.join(__dirname, 'used_keys.json');
const ACTIVE_KEYS_FILE = path.join(__dirname, 'active_keys.json');

// ===== ГЕНЕРАЦИЯ КЛЮЧЕЙ В ФОРМАТЕ AAA-000 =====
function generateKey() {
  const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
  const digits = '0123456789';
  const rand = (str, len) => Array.from({length: len}, () => str[Math.floor(Math.random() * str.length)]).join('');
  
  return `${rand(chars, 3)}-${rand(digits, 3)}`;
}

// Загрузка или создание активных ключей
let activeKeys = [];
if (fs.existsSync(ACTIVE_KEYS_FILE)) {
  activeKeys = JSON.parse(fs.readFileSync(ACTIVE_KEYS_FILE, 'utf8'));
} else {
  // Генерируем 100 ключей, если файла нет
  for (let i = 0; i < 100; i++) {
    activeKeys.push(generateKey());
  }
  fs.writeFileSync(ACTIVE_KEYS_FILE, JSON.stringify(activeKeys, null, 2));
}

// Загрузка использованных ключей (чтобы они не сгорали при перезапуске)
let usedKeys = [];
if (fs.existsSync(USED_KEYS_FILE)) {
  usedKeys = JSON.parse(fs.readFileSync(USED_KEYS_FILE, 'utf8'));
}

// Вывод в консоль (ты увидишь их в логах Render)
console.log('=== АКТИВНЫЕ КЛЮЧИ (AAA-000) ===');
activeKeys.forEach((key, index) => {
  console.log(`${index + 1}. ${key}`);
});
console.log('=============================');

// ===== МАРШРУТЫ =====

// 1. Проверка статуса входа
app.get('/api/check-auth', (req, res) => {
  const session = req.cookies.session;
  if (session && usedKeys.includes(session)) {
    res.json({ authenticated: true });
  } else {
    res.json({ authenticated: false });
  }
});

// 2. Активация ключа
app.post('/api/login', (req, res) => {
  const { key } = req.body;
  
  if (!key) return res.status(400).json({ error: 'Введите ключ' });
  const normalizedKey = key.trim().toUpperCase();

  // Проверяем, есть ли такой ключ в списке активных
  if (activeKeys.includes(normalizedKey)) {
    // Удаляем из активных
    activeKeys = activeKeys.filter(k => k !== normalizedKey);
    // Добавляем в использованные
    usedKeys.push(normalizedKey);

    // Сохраняем в файлы
    fs.writeFileSync(ACTIVE_KEYS_FILE, JSON.stringify(activeKeys, null, 2));
    fs.writeFileSync(USED_KEYS_FILE, JSON.stringify(usedKeys, null, 2));
    
    // Ставим куки на год
    res.cookie('session', normalizedKey, { maxAge: 365 * 24 * 60 * 60 * 1000, httpOnly: false });
    res.json({ success: true });
  } else if (usedKeys.includes(normalizedKey)) {
    // Ключ уже был использован
    res.status(401).json({ error: 'Этот ключ уже был использован' });
  } else {
    res.status(401).json({ error: 'Неверный ключ' });
  }
});

// 3. Выход
app.post('/api/logout', (req, res) => {
  res.clearCookie('session');
  res.json({ success: true });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Сервер запущен на порту ${PORT}`));
