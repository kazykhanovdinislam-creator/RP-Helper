const express = require('express');
const cookieParser = require('cookie-parser');
const fs = require('fs');
const path = require('path');
const app = express();

app.use(express.json({ limit: '10mb' }));
app.use(cookieParser());
app.use(express.static(path.join(__dirname, 'public')));

const DB_FILE = path.join(__dirname, 'database.json');

// Инициализация базы данных
let db = { 
    users: [], 
    keys: [], 
    bans: [], 
    logs: [], 
    banner: null,
    binders: { fsb: [], mvd: [] },
    notes: []
};

if (fs.existsSync(DB_FILE)) {
  try {
    const loaded = JSON.parse(fs.readFileSync(DB_FILE, 'utf8'));
    db = { ...db, ...loaded }; // Объединяем с дефолтной структурой
  } catch (e) {
    console.error('Ошибка чтения базы:', e);
  }
}

// Функция сохранения базы
function saveDB() {
  try {
    fs.writeFileSync(DB_FILE, JSON.stringify(db, null, 2));
  } catch (e) {
    console.error('Ошибка записи базы:', e);
  }
}

// API: Получить все данные при загрузке сайта
app.get('/api/data', (req, res) => {
  res.json(db);
});

// API: Синхронизация (сохранение изменений с сайта)
app.post('/api/sync', (req, res) => {
  const { users, keys, bans, logs, banner, binders, notes } = req.body;
  
  if (users) db.users = users;
  if (keys) db.keys = keys;
  if (bans) db.bans = bans;
  if (logs) db.logs = logs;
  if (banner !== undefined) db.banner = banner;
  if (binders) db.binders = binders;
  if (notes) db.notes = notes;
  
  saveDB();
  res.json({ success: true });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Сервер запущен на порту ${PORT}`));
