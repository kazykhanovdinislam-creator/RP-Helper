const express = require('express');
const axios = require('axios');
const path = require('path');
const app = express();

// ВСТАВЬ СВОИ ДАННЫЕ ИЗ DISCORD DEVELOPER PORTAL
const CLIENT_ID = '1578927441358098483';
const CLIENT_SECRET = 'pyzYoFUCZXItjoi0En1AdcqHZBsvbzNY';
const REDIRECT_URI = 'https://rp-helper-1.onrender.com/callback'; // Поменяешь после деплоя

app.use(express.static(path.join(__dirname, 'public')));

app.get('/login', (req, res) => {
  const url = `https://discord.com/oauth2/authorize?client_id=${CLIENT_ID}&redirect_uri=${encodeURIComponent(REDIRECT_URI)}&response_type=code&scope=identify`;
  res.redirect(url);
});

app.get('/callback', async (req, res) => {
  const { code } = req.query;
  if (!code) return res.send('Ошибка: нет кода');

  try {
    const tokenRes = await axios.post('https://discord.com/api/oauth2/token', new URLSearchParams({
      client_id: CLIENT_ID,
      client_secret: CLIENT_SECRET,
      grant_type: 'authorization_code',
      code: code,
      redirect_uri: REDIRECT_URI
    }), { headers: { 'Content-Type': 'application/x-www-form-urlencoded' } });

    const userRes = await axios.get('https://discord.com/api/users/@me', {
      headers: { Authorization: `Bearer ${tokenRes.data.access_token}` }
    });

    const user = userRes.data;
    
    res.send(`
      <script>
        localStorage.setItem('discordUser', '${user.username}');
        window.location.href = '/';
      </script>
    `);
  } catch (error) {
    console.error(error.response ? error.response.data : error.message);
    res.send('Ошибка авторизации');
  }
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log('Сервер запущен'));
