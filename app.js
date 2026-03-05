const express = require('express');
const helmet = require('helmet');
const { JSDOM } = require('jsdom');
const DOMPurify = require('dompurify');

const app = express();

// Настройка JSDOM для DOMPurify (серверная сторона)
const window = new JSDOM('').window;
const purify = DOMPurify(window);

// Middleware
app.use(express.urlencoded({ extended: true }));
app.set('view engine', 'ejs');

// CSP через Helmet - блокирует inline-скрипты
app.use(helmet.contentSecurityPolicy({
  directives: {
    defaultSrc: ["'self'"],
    scriptSrc: ["'self'"],
    styleSrc: ["'self'", "'unsafe-inline'"],
    imgSrc: ["'self'", "data:"],
  }
}));

// "База данных" комментариев
const comments = [];

// Форма для комментариев (защищена от XSS)
app.get('/', (req, res) => {
  res.render('index', { comments });
});

// Сохранение комментария с санитизацией и валидацией
app.post('/comment', (req, res) => {
  const text = req.body.text;
  
  // Валидация: не более 200 символов
  if (!text || text.length > 200) {
    return res.send('Комментарий должен быть не более 200 символов! <a href="/">Назад</a>');
  }
  
  // Санитизация через DOMPurify
  const cleanText = purify.sanitize(text);
  comments.push(cleanText);
  res.redirect('/');
});

app.listen(3000, () => console.log('Защищённый сервер запущен на http://localhost:3000'));

