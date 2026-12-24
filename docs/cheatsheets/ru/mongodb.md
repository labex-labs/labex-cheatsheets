---
reference: syntax
title: 'Шпаргалка по MongoDB | LabEx'
description: 'Изучите базу данных NoSQL MongoDB с помощью этой исчерпывающей шпаргалки. Краткий справочник по запросам MongoDB, агрегации, индексированию, шардингу, репликации и управлению документоориентированными базами данных.'
pdfUrl: '/cheatsheets/pdf/mongodb-cheatsheet.pdf'
---

# Шпаргалка по MongoDB

> [Изучите MongoDB с практическими лабораторными работами](https://labex.io/ru/learn/mongodb)
>
> Изучите управление базами данных NoSQL MongoDB с помощью практических лабораторных работ и сценариев реального мира. LabEx предлагает комплексные курсы по MongoDB, охватывающие основные операции, запросы документов, конвейеры агрегации, стратегии индексирования и продвинутые методы. Освойте документо-ориентированную модель данных MongoDB для создания масштабируемых и гибких приложений баз данных.

## Управление Базами Данных и Коллекциями

### Показать Базы Данных: `show dbs`

<!-- quick: show dbs -->

| Действие | Синтаксис |
| --- | --- |
| Показать все базы данных | `show dbs` |
| Показать текущую базу данных | `db` |
| Получить статистику базы данных | `db.stats()` |
| Получить справку по базе данных | `db.help()` |

### Использовать Базу Данных: `use database_name`

| Действие | Синтаксис |
| --- | --- |
| Переключиться на определенную базу данных (создается, если не существует). | `use mydb` |

```javascript
// Переключиться на базу данных myapp
use myapp
// Создать базу данных, вставив данные
use newdb
db.users.insertOne({name: "John"})
```

:::quiz mongodb-use-1
Что произойдет при выполнении команды `use newdb` в MongoDB?

- [ ] Она немедленно создает базу данных
- [x] Она переключается на базу данных (создает ее при первой вставке данных)
- [ ] Она удаляет базу данных
- [ ] Она показывает все коллекции в базе данных

Команда `use` переключается на базу данных, но MongoDB не создает базу данных до тех пор, пока вы не вставите первый документ. Это подход ленивого создания.
:::

### Удалить Базу Данных: `db.dropDatabase()`

| Действие | Синтаксис |
| --- | --- |
| Удаляет текущую базу данных и все ее коллекции. | `db.dropDatabase()` |

```javascript
// Удалить текущую базу данных
db.dropDatabase()
// Подтвердить с именем базы данных
use myapp
db.dropDatabase()
```

### Показать Коллекции: `show collections`

<!-- quick: show collections -->

| Действие | Синтаксис |
| --- | --- |
| Показать все коллекции | `show collections` |
| Альтернативный метод | `db.runCommand("listCollections")` |

### Создать Коллекцию: `db.createCollection()`

| Действие | Синтаксис |
| --- | --- |
| Создает новую коллекцию с необязательной конфигурацией. | `db.createCollection("users")` |

```javascript
// Создать простую коллекцию
db.createCollection('users')
// Создать с опциями
db.createCollection('logs', {
  capped: true,
  size: 1000000,
  max: 1000,
})
```

### Удалить Коллекцию: `db.collection.drop()`

| Действие | Синтаксис |
| --- | --- |
| Удалить коллекцию users | `db.users.drop()` |
| Проверить, была ли коллекция удалена | `show collections` |

## Структура и Информация о Документах

### Статистика Коллекции: `db.collection.stats()`

<!-- quick: db.users.stats() -->

| Действие | Синтаксис |
| --- | --- |
| Статистика коллекции | `db.users.stats()` |
| Посчитать документы | `db.users.countDocuments()` |
| Оценочное количество (быстрее) | `db.users.estimatedDocumentCount()` |
| Проверить индексы коллекции | `db.users.getIndexes()` |

### Образцы Документов: `db.collection.findOne()`

| Действие | Синтаксис |
| --- | --- |
| Получить один документ | `db.users.findOne()` |
| Получить конкретный документ | `db.users.findOne({ name: 'John' })` |
| Получить документ со всеми полями | `db.users.findOne({}, { _id: 0 })` |

### Исследовать Данные: `db.collection.find().limit()`

| Действие | Синтаксис |
| --- | --- |
| Первые 5 документов | `db.users.find().limit(5)` |
| Пропустить и ограничить (пагинация) | `db.users.find().skip(10).limit(5)` |
| Красивое форматирование | `db.users.find().pretty()` |

## Вставка Документов (Create)

### Вставить Один: `db.collection.insertOne()`

| Действие | Синтаксис |
| --- | --- |
| Добавляет один документ в коллекцию. | `db.users.insertOne({ name: "Ada" })` |

```javascript
// Вставить один документ
db.users.insertOne({
  name: 'John Doe',
  age: 30,
  email: 'john@example.com',
})
// Вставить с пользовательским _id
db.users.insertOne({
  _id: 'custom_id_123',
  name: 'Jane Doe',
  status: 'active',
})
```

:::quiz mongodb-insert-1
Что возвращает `db.users.insertOne()`?

- [x] Объект подтверждения с _id вставленного документа
- [ ] Вставленный документ
- [ ] Ничего
- [ ] Количество вставленных документов

`insertOne()` возвращает объект подтверждения, содержащий `acknowledged: true` и `insertedId` с `_id` вставленного документа (или пользовательский `_id`, если он был предоставлен).
:::

### Вставить Несколько: `db.collection.insertMany()`

| Действие | Синтаксис |
| --- | --- |
| Добавляет несколько документов за одну операцию. | `db.users.insertMany([{ name: "Ada" }, { name: "Sam" }])` |

```javascript
// Вставить несколько документов
db.users.insertMany([
  { name: 'Alice', age: 25 },
  { name: 'Bob', age: 35 },
  { name: 'Charlie', age: 28 },
])
// Вставить с опциями
db.users.insertMany(
  [
    { name: 'Dave', age: 40 },
    { name: 'Eve', age: 22 },
  ],
  { ordered: false },
)
```

### Вставка с Датой: `new Date()`

| Действие | Синтаксис |
| --- | --- |
| Добавление документов с полями временных меток. | `db.logs.insertOne({ createdAt: new Date() })` |

```javascript
// Вставить с текущей датой
db.posts.insertOne({
  title: 'Мой Блогпост',
  content: 'Содержимое поста здесь',
  createdAt: new Date(),
  publishDate: ISODate('2024-01-15'),
})
```

### Вставка Вложенных Документов

| Действие | Синтаксис |
| --- | --- |
| Добавление документов с внедренными объектами и массивами. | `db.users.insertOne({ address: { city: "Paris" } })` |

```javascript
// Вставить с вложенными объектами
db.users.insertOne({
  name: 'John Doe',
  address: {
    street: '123 Main St',
    city: 'New York',
    zip: '10001',
  },
  hobbies: ['reading', 'swimming', 'coding'],
})
```

## Запросы Документов (Read)

### Базовый Поиск: `db.collection.find()`

<!-- quick: db.users.find().limit(10) -->

| Действие | Синтаксис |
| --- | --- |
| Найти все документы | `db.users.find()` |
| Найти с условием | `db.users.find({ age: 30 })` |
| Найти с несколькими условиями (AND) | `db.users.find({ age: 30, status: 'active' })` |
| Найти с условием OR | `db.users.find({ $or: [{ age: 25 }, { age: 30 }] })` |

### Проекция: `db.collection.find({}, {})`

<!-- quick: db.users.find({}, {name: 1, _id: 0}) -->

| Действие | Синтаксис |
| --- | --- |
| Включить определенные поля | `db.users.find({}, { name: 1, age: 1 })` |
| Исключить определенные поля | `db.users.find({}, { password: 0, _id: 0 })` |
| Проекция вложенного поля | `db.users.find({}, { 'address.city': 1 })` |

### Операторы Запроса: `$gt`, `$lt`, `$in` и т.д.

| Действие | Синтаксис |
| --- | --- |
| Больше чем, меньше чем | `db.users.find({ age: { $gt: 25, $lt: 40 } })` |
| В массиве | `db.users.find({ status: { $in: ['active', 'pending'] } })` |
| Не равно | `db.users.find({ status: { $ne: 'inactive' } })` |
| Существует | `db.users.find({ email: { $exists: true } })` |

:::quiz mongodb-query-1
Что означает `$gt` в запросах MongoDB?

- [ ] Больше или равно
- [x] Больше чем
- [ ] Группировать по
- [ ] Получить общее

`$gt` — это оператор сравнения, означающий "больше чем". Он используется в запросах вида `{ age: { $gt: 25 } }` для поиска документов, где поле age больше 25.
:::

### Поиск по Тексту: `$text`, `$regex`

| Действие | Синтаксис |
| --- | --- |
| Поиск по тексту (требуется текстовый индекс) | `db.posts.find({ $text: { $search: 'mongodb tutorial' } })` |
| Поиск по регулярному выражению | `db.users.find({ name: { $regex: '^John', $options: 'i' } })` |
| Поиск без учета регистра | `db.users.find({ email: { $regex: '@gmail.com$' } })` |

## Обновление Документов

### Обновить Один: `db.collection.updateOne()`

| Действие | Синтаксис |
| --- | --- |
| Изменяет первый документ, соответствующий запросу. | `db.users.updateOne({ id: 1 }, { $set: { active: true } })` |

```javascript
// Обновить одно поле
db.users.updateOne({ name: 'John Doe' }, { $set: { age: 31 } })
// Обновить несколько полей
db.users.updateOne(
  { _id: ObjectId('...') },
  { $set: { age: 31, status: 'updated' } },
)
// Upsert (вставить, если не найдено)
db.users.updateOne(
  { name: 'New User' },
  { $set: { age: 25 } },
  { upsert: true },
)
```

### Обновить Несколько: `db.collection.updateMany()`

| Действие | Синтаксис |
| --- | --- |
| Обновить несколько документов | `db.users.updateMany({ status: 'inactive' }, { $set: { status: 'archived' } })` |
| Увеличить значения | `db.posts.updateMany({ category: 'tech' }, { $inc: { views: 1 } })` |

### Операторы Обновления: `$set`, `$unset`, `$push`

| Действие | Синтаксис |
| --- | --- |
| Добавить в массив | `db.users.updateOne({ name: 'John' }, { $push: { hobbies: 'gaming' } })` |
| Удалить из массива | `db.users.updateOne({ name: 'John' }, { $pull: { hobbies: 'reading' } })` |

```javascript
// Установить и удалить поля
db.users.updateOne(
  { name: 'John' },
  { $set: { lastLogin: new Date() }, $unset: { temp: '' } },
)
// Добавить в массив
db.users.updateOne({ name: 'John' }, { $push: { hobbies: 'gaming' } })
// Удалить из массива
db.users.updateOne({ name: 'John' }, { $pull: { hobbies: 'reading' } })
```

:::quiz mongodb-update-1
Что делает `$set` в операциях обновления MongoDB?

- [ ] Удаляет поле
- [ ] Добавляет элемент в массив
- [x] Устанавливает значение поля
- [ ] Удаляет элемент из массива

Оператор `$set` устанавливает значение поля в документе. Если поле не существует, он его создает. Если оно существует, он обновляет значение.
:::

### Заменить Документ: `db.collection.replaceOne()`

| Действие | Синтаксис |
| --- | --- |
| Заменяет весь документ, кроме поля \_id. | `db.users.replaceOne({ id: 1 }, { id: 1, name: "Ada" })` |

```javascript
// Заменить весь документ
db.users.replaceOne(
  { name: 'John Doe' },
  {
    name: 'John Smith',
    age: 35,
    email: 'johnsmith@example.com',
  },
)
```

## Агрегация Данных

### Базовая Агрегация: `db.collection.aggregate()`

| Действие | Синтаксис |
| --- | --- |
| Обработка данных через конвейер стадий агрегации. | `db.users.aggregate([{ $match: { active: true } }])` |

```javascript
// Группировать и считать
db.users.aggregate([{ $group: { _id: '$status', count: { $sum: 1 } } }])
// Фильтровать и группировать
db.orders.aggregate([
  { $match: { status: 'completed' } },
  { $group: { _id: '$customerId', total: { $sum: '$amount' } } },
])
```

### Общие Стадии: `$match`, `$group`, `$sort`

| Действие | Синтаксис |
| --- | --- |
| Используйте стадии конвейера для преобразования и анализа данных. | `db.users.aggregate([{ $sort: { age: 1 } }, { $limit: 10 }])` |

```javascript
// Сложный конвейер агрегации
db.sales.aggregate([
  { $match: { date: { $gte: ISODate('2024-01-01') } } },
  {
    $group: {
      _id: '$product',
      totalSales: { $sum: '$amount' },
      avgPrice: { $avg: '$price' },
    },
  },
  { $sort: { totalSales: -1 } },
  { $limit: 10 },
])
```

### Операторы Агрегации: `$sum`, `$avg`, `$max`

| Действие | Синтаксис |
| --- | --- |
| Вычисление статистических значений и выполнение математических операций. | `db.users.aggregate([{ $group: { _id: "$city", n: { $sum: 1 } } }])` |

```javascript
// Статистические операции
db.products.aggregate([
  {
    $group: {
      _id: '$category',
      maxPrice: { $max: '$price' },
      minPrice: { $min: '$price' },
      avgPrice: { $avg: '$price' },
      count: { $sum: 1 },
    },
  },
])
```

### Стадия Проекции: `$project`

| Действие | Синтаксис |
| --- | --- |
| Преобразование структуры документа и создание вычисляемых полей. | `db.users.aggregate([{ $project: { name: 1, _id: 0 } }])` |

```javascript
// Проекция и вычисление полей
db.users.aggregate([
  {
    $project: {
      name: 1,
      age: 1,
      isAdult: { $gte: ['$age', 18] },
      fullName: { $concat: ['$firstName', ' ', '$lastName'] },
    },
  },
])
```

## Удаление Документов

### Удалить Один: `db.collection.deleteOne()`

| Действие | Синтаксис |
| --- | --- |
| Удалить один документ | `db.users.deleteOne({ name: 'John Doe' })` |
| Удалить по ID | `db.users.deleteOne({ _id: ObjectId('...') })` |
| Удалить с условием | `db.posts.deleteOne({ status: 'draft', author: 'unknown' })` |

### Удалить Несколько: `db.collection.deleteMany()`

| Действие | Синтаксис |
| --- | --- |
| Удалить несколько документов | `db.users.deleteMany({ status: 'inactive' })` |
| Удалить все документы (будьте осторожны!) | `db.temp_collection.deleteMany({})` |

```javascript
// Удалить несколько документов
db.users.deleteMany({ status: 'inactive' })
// Удалить все документы (будьте осторожны!)
db.temp_collection.deleteMany({})
// Удалить с условием по дате
db.logs.deleteMany({
  createdAt: { $lt: new Date('2024-01-01') },
})
```

### Найти и Удалить: `db.collection.findOneAndDelete()`

| Действие | Синтаксис |
| --- | --- |
| Найти и удалить | `const deletedDoc = db.users.findOneAndDelete({ status: 'pending' })` |
| Найти и удалить с опциями | `db.queue.findOneAndDelete({ processed: false }, { sort: { priority: -1 } })` |

## Индексирование и Производительность

### Создать Индекс: `db.collection.createIndex()`

| Действие | Синтаксис |
| --- | --- |
| Индекс по одному полю | `db.users.createIndex({ email: 1 })` |
| Составной индекс | `db.users.createIndex({ status: 1, createdAt: -1 })` |
| Текстовый индекс для поиска | `db.posts.createIndex({ title: 'text', content: 'text' })` |
| Уникальный индекс | `db.users.createIndex({ email: 1 }, { unique: true })` |

### Управление Индексами: `getIndexes()`, `dropIndex()`

<!-- quick: db.users.getIndexes() -->

| Действие | Синтаксис |
| --- | --- |
| Список всех индексов | `db.users.getIndexes()` |
| Удалить конкретный индекс | `db.users.dropIndex({ email: 1 })` |
| Удалить индекс по имени | `db.users.dropIndex('email_1')` |
| Удалить все индексы, кроме _id | `db.users.dropIndexes()` |

### Производительность Запросов: `explain()`

| Действие | Синтаксис |
| --- | --- |
| Объяснить выполнение запроса | `db.users.find({ age: { $gt: 25 } }).explain('executionStats')` |
| Проверить, используется ли индекс | `db.users.find({ email: 'john@example.com' }).explain()` |

```javascript
// Объяснить выполнение запроса
db.users.find({ age: { $gt: 25 } }).explain('executionStats')
// Проверить, используется ли индекс
db.users.find({ email: 'john@example.com' }).explain()
// Проанализировать производительность агрегации
db.users
  .aggregate([
    { $match: { status: 'active' } },
    { $group: { _id: '$department', count: { $sum: 1 } } },
  ])
  .explain('executionStats')
```

### Советы по Производительности

| Действие | Синтаксис |
| --- | --- |
| Использовать проекцию для ограничения объема передаваемых данных | `db.users.find({ status: 'active' }, { name: 1, email: 1 })` |
| Ограничить результаты для лучшей производительности | `db.posts.find().sort({ createdAt: -1 }).limit(10)` |
| Использовать hint для принудительного использования индекса | `db.users.find({ age: 25 }).hint({ age: 1 })` |

## Оболочка MongoDB и Подключение

### Подключение к MongoDB: `mongosh`

| Действие | Синтаксис |
| --- | --- |
| Подключение к локальному MongoDB | `mongosh` |
| Подключение к определенному хосту и порту | `mongosh "mongodb://localhost:27017"` |
| Подключение к удаленному серверу | `mongosh "mongodb://username:password@host:port/database"` |
| Подключение с опциями | `mongosh --host localhost --port 27017` |

### Помощники Оболочки: `help`, `exit`

| Действие | Синтаксис |
| --- | --- |
| Общая справка | `help` |
| Справка по базе данных | `db.help()` |
| Справка по коллекции | `db.users.help()` |
| Выход из оболочки | `exit` |

### Переменные Оболочки и Настройки

| Действие | Синтаксис |
| --- | --- |
| Настроить параметры отображения | `db.users.find().pretty()` |
| Показать время выполнения | `db.users.find({ age: 25 }).explain('executionStats')` |

```javascript
// Установить переменную
var myQuery = { status: 'active' }
db.users.find(myQuery)
// Настроить параметры отображения
db.users.find().pretty()
// Показать время выполнения
db.users.find({ age: 25 }).explain('executionStats')
// Использование JavaScript в оболочке
var user = db.users.findOne({ name: 'John' })
print('User age: ' + user.age)
```

## Импорт и Экспорт Данных

### Импорт Данных: `mongoimport`

| Действие | Синтаксис |
| --- | --- |
| Загрузка данных из файлов JSON, CSV или TSV в MongoDB. | `mongoimport --db mydb --collection users --file users.json` |

```bash
# Импорт JSON файла
mongoimport --db myapp --collection users --file users.json
# Импорт CSV файла
mongoimport --db myapp --collection products \
  --type csv --headerline --file products.csv
# Импорт с upsert
mongoimport --db myapp --collection users \
  --file users.json --mode upsert
```

### Экспорт Данных: `mongoexport`

| Действие | Синтаксис |
| --- | --- |
| Экспорт данных MongoDB в формат JSON или CSV. | `mongoexport --db mydb --collection users --out users.json` |

```bash
# Экспорт в JSON
mongoexport --db myapp --collection users \
  --out users.json
# Экспорт в CSV
mongoexport --db myapp --collection users \
  --type csv --fields name,email,age --out users.csv
# Экспорт с запросом
mongoexport --db myapp --collection users \
  --query '{"status":"active"}' --out active_users.json
```

### Резервное Копирование: `mongodump`

| Действие | Синтаксис |
| --- | --- |
| Резервное копирование всей базы данных | `mongodump --db myapp --out /backup/` |
| Резервное копирование конкретной коллекции | `mongodump --db myapp --collection users --out /backup/` |
| Резервное копирование с сжатием | `mongodump --db myapp --gzip --out /backup/` |

### Восстановление: `mongorestore`

| Действие | Синтаксис |
| --- | --- |
| Восстановление базы данных | `mongorestore --db myapp /backup/myapp/` |
| Восстановление с удалением (drop) | `mongorestore --db myapp --drop /backup/myapp/` |
| Восстановление сжатой резервной копии | `mongorestore --gzip --db myapp /backup/myapp/` |

## Установка и Настройка MongoDB

### Сервер MongoDB Community

| Действие | Синтаксис |
| --- | --- |
| Ubuntu/Debian | `sudo apt-get install -y mongodb-org` |
| Запуск службы MongoDB | `sudo systemctl start mongod` |
| Включение автозапуска | `sudo systemctl enable mongod` |
| Проверка статуса | `sudo systemctl status mongod` |

### Установка через Docker

| Действие | Синтаксис |
| --- | --- |
| Загрузить образ MongoDB | `docker pull mongo` |
| Подключение к контейнеру | `docker exec -it mongodb mongosh` |

```bash
# Загрузить образ MongoDB
docker pull mongo
# Запустить контейнер MongoDB
docker run --name mongodb -d \
  -p 27017:27017 \
  -v mongodb_data:/data/db \
  mongo
# Подключение к контейнеру
docker exec -it mongodb mongosh
```

### MongoDB Compass (GUI)

| Действие | Синтаксис |
| --- | --- |
| Установка и использование официального графического инструмента MongoDB. | `mongodb://localhost:27017` |

```bash
# Загрузить с mongodb.com
# Подключение с использованием строки подключения
mongodb://localhost:27017
# Доступные функции:
# - Визуальный конструктор запросов
# - Анализ схемы
# - Мониторинг производительности
# - Управление индексами
```

## Конфигурация и Безопасность

### Аутентификация: Создание Пользователей

| Действие | Синтаксис |
| --- | --- |
| Настройка пользователей базы данных с соответствующими ролями и разрешениями. | `mongosh --username user --authenticationDatabase admin` |

```javascript
// Создать администратора
use admin
db.createUser({
  user: "admin",
  pwd: "securepassword",
  roles: [{role: "root", db: "admin"}]
})
// Создать пользователя базы данных
use myapp
db.createUser({
  user: "appuser",
  pwd: "password123",
  roles: [{role: "readWrite", db: "myapp"}]
})
```

### Включение Аутентификации

| Действие | Синтаксис |
| --- | --- |
| Перезапустить MongoDB | `sudo systemctl restart mongod` |
| Подключение с аутентификацией | `mongosh -u admin -p --authenticationDatabase admin` |

```bash
# Редактировать /etc/mongod.conf
security:
  authorization: enabled
# Перезапустить MongoDB
sudo systemctl restart mongod
# Подключение с аутентификацией
mongosh -u admin -p --authenticationDatabase admin
```

### Репликация: `rs.initiate()`

| Действие | Синтаксис |
| --- | --- |
| Настройка реплика-сетов для высокой доступности. | `rs.status()` |

```javascript
// Инициализировать реплика-сет
rs.initiate({
  _id: 'myReplicaSet',
  members: [
    { _id: 0, host: 'mongodb1:27017' },
    { _id: 1, host: 'mongodb2:27017' },
    { _id: 2, host: 'mongodb3:27017' },
  ],
})
// Проверить статус реплика-сета
rs.status()
```

### Опции Конфигурации

| Действие | Синтаксис |
| --- | --- |
| Общие настройки конфигурации MongoDB. | `mongod --config /etc/mongod.conf` |

```yaml
# Пример mongod.conf
storage:
  dbPath: /var/lib/mongodb
systemLog:
  destination: file
  path: /var/log/mongodb/mongod.log
net:
  port: 27017
  bindIp: 127.0.0.1
processManagement:
  fork: true
```

## Обработка Ошибок и Отладка

### Распространенные Ошибки и Решения

| Действие | Синтаксис |
| --- | --- |
| Проверить, запущена ли MongoDB | `sudo systemctl status mongod` |
| Проверить доступность порта | `netstat -tuln \| grep 27017` |

```javascript
// Ошибки подключения
// Проверить, запущена ли MongoDB
sudo systemctl status mongod
// Проверить доступность порта
netstat -tuln | grep 27017
// Обработка ошибок дублирования ключа
try {
  db.users.insertOne({email: "existing@example.com"})
} catch (e) {
  if (e.code === 11000) {
    print("Email already exists")
  }
}
```

### Мониторинг: `db.currentOp()`, `db.serverStatus()`

| Действие | Синтаксис |
| --- | --- |
| Проверить текущие операции | `db.currentOp()` |
| Убить долго выполняющуюся операцию | `db.killOp(operationId)` |
| Статус сервера | `db.serverStatus()` |
| Статистика подключения | `db.runCommand({ connPoolStats: 1 })` |

### Профилирование: `db.setProfilingLevel()`

| Действие | Синтаксис |
| --- | --- |
| Включить профилирование для медленных операций (>100 мс) | `db.setProfilingLevel(1, { slowms: 100 })` |
| Включить профилирование для всех операций | `db.setProfilingLevel(2)` |
| Просмотреть данные профилировщика | `db.system.profile.find().sort({ ts: -1 }).limit(5)` |
| Отключить профилирование | `db.setProfilingLevel(0)` |

## Продвинутые Операции

### Транзакции: `session.startTransaction()`

| Действие | Синтаксис |
| --- | --- |
| Использование многодокументных транзакций для согласованности данных. | `const session = db.getMongo().startSession()` |

```javascript
// Начать сеанс и транзакцию
const session = db.getMongo().startSession()
session.startTransaction()
try {
  const users = session.getDatabase('myapp').users
  const accounts = session.getDatabase('myapp').accounts

  users.insertOne({ name: 'John', balance: 100 })
  accounts.updateOne({ userId: 'john' }, { $inc: { balance: -100 } })

  session.commitTransaction()
} catch (error) {
  session.abortTransaction()
} finally {
  session.endSession()
}
```

### Потоки Изменений: `db.collection.watch()`

| Действие | Синтаксис |
| --- | --- |
| Наблюдение за изменениями в коллекциях в реальном времени. | `db.users.watch()` |

```javascript
// Наблюдать за изменениями в коллекции
const changeStream = db.users.watch()
changeStream.on('change', (change) => {
  console.log('Change detected:', change)
})
// Наблюдать с фильтром
const pipeline = [{ $match: { operationType: 'insert' } }]
const changeStream = db.users.watch(pipeline)
```

## Связанные Ссылки

- [Шпаргалка по Базам Данных](./database.md)
- [Шпаргалка по MySQL](./mysql.md)
- [Шпаргалка по PostgreSQL](./postgresql.md)
- [Шпаргалка по Redis](./redis.md)
- [Шпаргалка по SQLite](./sqlite.md)
- [Шпаргалка по Python](https://labex.io/pythoncheatsheet/ru)
- [Шпаргалка по JavaScript](./javascript.md)
- [Шпаргалка по Docker](./docker.md)
- [Шпаргалка по DevOps](./devops.md)
