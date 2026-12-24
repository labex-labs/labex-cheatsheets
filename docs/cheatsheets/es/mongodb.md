---
reference: syntax
title: 'Hoja de Trucos de MongoDB | LabEx'
description: 'Aprenda la base de datos NoSQL MongoDB con esta hoja de trucos completa. Referencia rápida para consultas, agregación, indexación, sharding, replicación y gestión de bases de datos de documentos en MongoDB.'
pdfUrl: '/cheatsheets/pdf/mongodb-cheatsheet.pdf'
---

# Hoja de Trucos de MongoDB

> [Aprenda MongoDB con Laboratorios Prácticos](https://labex.io/es/learn/mongodb)
>
> Aprenda la gestión de bases de datos NoSQL de MongoDB a través de laboratorios prácticos y escenarios del mundo real. LabEx ofrece cursos completos de MongoDB que cubren operaciones esenciales, consultas de documentos, pipelines de agregación, estrategias de indexación y técnicas avanzadas. Domine el modelo de datos basado en documentos de MongoDB para construir aplicaciones de bases de datos escalables y flexibles.

## Gestión de Bases de Datos y Colecciones

### Mostrar Bases de Datos: `show dbs`

<!-- quick: show dbs -->

| Acción | Sintaxis |
| --- | --- |
| Mostrar todas las bases de datos | `show dbs` |
| Mostrar la base de datos actual | `db` |
| Obtener estadísticas de la base de datos | `db.stats()` |
| Obtener ayuda de la base de datos | `db.help()` |

### Usar Base de Datos: `use database_name`

| Acción | Sintaxis |
| --- | --- |
| Cambia a una base de datos específica (se crea si no existe). | `use mydb` |

```javascript
// Cambiar a la base de datos myapp
use myapp
// Crear base de datos insertando datos
use newdb
db.users.insertOne({name: "John"})
```

:::quiz mongodb-use-1
¿Qué sucede cuando ejecutas `use newdb` en MongoDB?

- [ ] Crea la base de datos inmediatamente
- [x] Cambia a la base de datos (la crea cuando insertas datos por primera vez)
- [ ] Elimina la base de datos
- [ ] Muestra todas las colecciones en la base de datos

El comando `use` cambia a una base de datos, pero MongoDB no la crea hasta que insertas el primer documento. Este es un enfoque de creación perezosa.
:::

### Eliminar Base de Datos: `db.dropDatabase()`

| Acción | Sintaxis |
| --- | --- |
| Elimina la base de datos actual y todas sus colecciones. | `db.dropDatabase()` |

```javascript
// Eliminar la base de datos actual
db.dropDatabase()
// Confirmar con el nombre de la base de datos
use myapp
db.dropDatabase()
```

### Mostrar Colecciones: `show collections`

<!-- quick: show collections -->

| Acción | Sintaxis |
| --- | --- |
| Mostrar todas las colecciones | `show collections` |
| Método alternativo | `db.runCommand("listCollections")` |

### Crear Colección: `db.createCollection()`

| Acción | Sintaxis |
| --- | --- |
| Crea una nueva colección con configuración opcional. | `db.createCollection("users")` |

```javascript
// Crear colección simple
db.createCollection('users')
// Crear con opciones
db.createCollection('logs', {
  capped: true,
  size: 1000000,
  max: 1000,
})
```

### Eliminar Colección: `db.collection.drop()`

| Acción | Sintaxis |
| --- | --- |
| Eliminar colección users | `db.users.drop()` |
| Verificar si la colección fue eliminada | `show collections` |

## Estructura e Información del Documento

### Estadísticas de Colección: `db.collection.stats()`

<!-- quick: db.users.stats() -->

| Acción | Sintaxis |
| --- | --- |
| Estadísticas de la colección | `db.users.stats()` |
| Contar documentos | `db.users.countDocuments()` |
| Conteo estimado (más rápido) | `db.users.estimatedDocumentCount()` |
| Verificar índices de la colección | `db.users.getIndexes()` |

### Documentos de Muestra: `db.collection.findOne()`

| Acción | Sintaxis |
| --- | --- |
| Obtener un documento | `db.users.findOne()` |
| Obtener documento específico | `db.users.findOne({ name: 'John' })` |
| Obtener documento mostrando todos los campos | `db.users.findOne({}, { _id: 0 })` |

### Explorar Datos: `db.collection.find().limit()`

| Acción | Sintaxis |
| --- | --- |
| Primeros 5 documentos | `db.users.find().limit(5)` |
| Omitir y limitar (paginación) | `db.users.find().skip(10).limit(5)` |
| Formato bonito | `db.users.find().pretty()` |

## Inserción de Documentos (Crear)

### Insertar Uno: `db.collection.insertOne()`

| Acción | Sintaxis |
| --- | --- |
| Añade un único documento a una colección. | `db.users.insertOne({ name: "Ada" })` |

```javascript
// Insertar documento único
db.users.insertOne({
  name: 'John Doe',
  age: 30,
  email: 'john@example.com',
})
// Insertar con _id personalizado
db.users.insertOne({
  _id: 'custom_id_123',
  name: 'Jane Doe',
  status: 'active',
})
```

:::quiz mongodb-insert-1
¿Qué devuelve `db.users.insertOne()`?

- [x] Un objeto de acuse de recibo con el _id del documento insertado
- [ ] El documento insertado
- [ ] Nada
- [ ] El número de documentos insertados

`insertOne()` devuelve un objeto de acuse de recibo que contiene `acknowledged: true` y `insertedId` con el `_id` del documento insertado (o el `_id` personalizado si se proporcionó).
:::

### Insertar Varios: `db.collection.insertMany()`

| Acción | Sintaxis |
| --- | --- |
| Añade múltiples documentos en una sola operación. | `db.users.insertMany([{ name: "Ada" }, { name: "Sam" }])` |

```javascript
// Insertar múltiples documentos
db.users.insertMany([
  { name: 'Alice', age: 25 },
  { name: 'Bob', age: 35 },
  { name: 'Charlie', age: 28 },
])
// Insertar con opciones
db.users.insertMany(
  [
    { name: 'Dave', age: 40 },
    { name: 'Eve', age: 22 },
  ],
  { ordered: false },
)
```

### Insertar con Fecha: `new Date()`

| Acción | Sintaxis |
| --- | --- |
| Añade documentos con campos de marca de tiempo. | `db.logs.insertOne({ createdAt: new Date() })` |

```javascript
// Insertar con fecha actual
db.posts.insertOne({
  title: 'Mi Publicación de Blog',
  content: 'Contenido de la publicación aquí',
  createdAt: new Date(),
  publishDate: ISODate('2024-01-15'),
})
```

### Insertar Documentos Anidados

| Acción | Sintaxis |
| --- | --- |
| Añade documentos con objetos y arrays incrustados. | `db.users.insertOne({ address: { city: "Paris" } })` |

```javascript
// Insertar con objetos anidados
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

## Consulta de Documentos (Leer)

### Búsqueda Básica: `db.collection.find()`

<!-- quick: db.users.find().limit(10) -->

| Acción | Sintaxis |
| --- | --- |
| Encontrar todos los documentos | `db.users.find()` |
| Encontrar con condición | `db.users.find({ age: 30 })` |
| Encontrar con múltiples condiciones (AND) | `db.users.find({ age: 30, status: 'active' })` |
| Encontrar con condición OR | `db.users.find({ $or: [{ age: 25 }, { age: 30 }] })` |

### Proyección: `db.collection.find({}, {})`

<!-- quick: db.users.find({}, {name: 1, _id: 0}) -->

| Acción | Sintaxis |
| --- | --- |
| Incluir campos específicos | `db.users.find({}, { name: 1, age: 1 })` |
| Excluir campos específicos | `db.users.find({}, { password: 0, _id: 0 })` |
| Proyección de campo anidado | `db.users.find({}, { 'address.city': 1 })` |

### Operadores de Consulta: `$gt`, `$lt`, `$in`, etc.

| Acción | Sintaxis |
| --- | --- |
| Mayor que, menor que | `db.users.find({ age: { $gt: 25, $lt: 40 } })` |
| En array | `db.users.find({ status: { $in: ['active', 'pending'] } })` |
| No igual | `db.users.find({ status: { $ne: 'inactive' } })` |
| Existe | `db.users.find({ email: { $exists: true } })` |

:::quiz mongodb-query-1
¿Qué significa `$gt` en las consultas de MongoDB?

- [ ] Mayor o igual que
- [x] Mayor que
- [ ] Agrupar por
- [ ] Obtener total

`$gt` es un operador de comparación que significa "mayor que". Se utiliza en consultas como `{ age: { $gt: 25 } }` para encontrar documentos donde el campo edad es mayor que 25.
:::

### Búsqueda de Texto: `$text`, `$regex`

| Acción | Sintaxis |
| --- | --- |
| Búsqueda de texto (requiere índice de texto) | `db.posts.find({ $text: { $search: 'mongodb tutorial' } })` |
| Búsqueda Regex | `db.users.find({ name: { $regex: '^John', $options: 'i' } })` |
| Búsqueda insensible a mayúsculas y minúsculas | `db.users.find({ email: { $regex: '@gmail.com$' } })` |

## Actualizaciones de Documentos

### Actualizar Uno: `db.collection.updateOne()`

| Acción | Sintaxis |
| --- | --- |
| Modifica el primer documento que coincide con la consulta. | `db.users.updateOne({ id: 1 }, { $set: { active: true } })` |

```javascript
// Actualizar campo único
db.users.updateOne({ name: 'John Doe' }, { $set: { age: 31 } })
// Actualizar múltiples campos
db.users.updateOne(
  { _id: ObjectId('...') },
  { $set: { age: 31, status: 'updated' } },
)
// Upsert (insertar si no se encuentra)
db.users.updateOne(
  { name: 'New User' },
  { $set: { age: 25 } },
  { upsert: true },
)
```

### Actualizar Varios: `db.collection.updateMany()`

| Acción | Sintaxis |
| --- | --- |
| Actualizar múltiples documentos | `db.users.updateMany({ status: 'inactive' }, { $set: { status: 'archived' } })` |
| Incrementar valores | `db.posts.updateMany({ category: 'tech' }, { $inc: { views: 1 } })` |

### Operadores de Actualización: `$set`, `$unset`, `$push`

| Acción | Sintaxis |
| --- | --- |
| Añadir a array | `db.users.updateOne({ name: 'John' }, { $push: { hobbies: 'gaming' } })` |
| Extraer de array | `db.users.updateOne({ name: 'John' }, { $pull: { hobbies: 'reading' } })` |

```javascript
// Establecer y anular campos
db.users.updateOne(
  { name: 'John' },
  { $set: { lastLogin: new Date() }, $unset: { temp: '' } },
)
// Añadir a array
db.users.updateOne({ name: 'John' }, { $push: { hobbies: 'gaming' } })
// Extraer de array
db.users.updateOne({ name: 'John' }, { $pull: { hobbies: 'reading' } })
```

:::quiz mongodb-update-1
¿Qué hace `$set` en las operaciones de actualización de MongoDB?

- [ ] Elimina un campo
- [ ] Añade un elemento a un array
- [x] Establece el valor de un campo
- [ ] Elimina un elemento de un array

El operador `$set` establece el valor de un campo en un documento. Si el campo no existe, lo crea. Si existe, actualiza el valor.
:::

### Reemplazar Documento: `db.collection.replaceOne()`

| Acción | Sintaxis |
| --- | --- |
| Reemplaza un documento completo excepto el campo \_id. | `db.users.replaceOne({ id: 1 }, { id: 1, name: "Ada" })` |

```javascript
// Reemplazar documento completo
db.users.replaceOne(
  { name: 'John Doe' },
  {
    name: 'John Smith',
    age: 35,
    email: 'johnsmith@example.com',
  },
)
```

## Agregación de Datos

### Agregación Básica: `db.collection.aggregate()`

| Acción | Sintaxis |
| --- | --- |
| Procesa datos a través de etapas del pipeline de agregación. | `db.users.aggregate([{ $match: { active: true } }])` |

```javascript
// Agrupar y contar
db.users.aggregate([{ $group: { _id: '$status', count: { $sum: 1 } } }])
// Coincidir y agrupar
db.orders.aggregate([
  { $match: { status: 'completed' } },
  { $group: { _id: '$customerId', total: { $sum: '$amount' } } },
])
```

### Etapas Comunes: `$match`, `$group`, `$sort`

| Acción | Sintaxis |
| --- | --- |
| Utiliza etapas del pipeline para transformar y analizar datos. | `db.users.aggregate([{ $sort: { age: 1 } }, { $limit: 10 }])` |

```javascript
// Pipeline de agregación complejo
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

### Operadores de Agregación: `$sum`, `$avg`, `$max`

| Acción | Sintaxis |
| --- | --- |
| Calcula valores estadísticos y realiza operaciones matemáticas. | `db.users.aggregate([{ $group: { _id: "$city", n: { $sum: 1 } } }])` |

```javascript
// Operaciones estadísticas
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

### Etapa de Proyección: `$project`

| Acción | Sintaxis |
| --- | --- |
| Transforma la estructura del documento y crea campos calculados. | `db.users.aggregate([{ $project: { name: 1, _id: 0 } }])` |

```javascript
// Proyectar y calcular campos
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

## Eliminación de Documentos

### Eliminar Uno: `db.collection.deleteOne()`

| Acción | Sintaxis |
| --- | --- |
| Eliminar documento único | `db.users.deleteOne({ name: 'John Doe' })` |
| Eliminar por ID | `db.users.deleteOne({ _id: ObjectId('...') })` |
| Eliminar con condición | `db.posts.deleteOne({ status: 'draft', author: 'unknown' })` |

### Eliminar Varios: `db.collection.deleteMany()`

| Acción | Sintaxis |
| --- | --- |
| Eliminar múltiples documentos | `db.users.deleteMany({ status: 'inactive' })` |
| Eliminar todos los documentos (¡cuidado!) | `db.temp_collection.deleteMany({})` |

```javascript
// Eliminar múltiples documentos
db.users.deleteMany({ status: 'inactive' })
// Eliminar todos los documentos (¡cuidado!)
db.temp_collection.deleteMany({})
// Eliminar con condición de fecha
db.logs.deleteMany({
  createdAt: { $lt: new Date('2024-01-01') },
})
```

### Encontrar y Eliminar: `db.collection.findOneAndDelete()`

| Acción | Sintaxis |
| --- | --- |
| Encontrar y eliminar | `const deletedDoc = db.users.findOneAndDelete({ status: 'pending' })` |
| Encontrar y eliminar con opciones | `db.queue.findOneAndDelete({ processed: false }, { sort: { priority: -1 } })` |

## Indexación y Rendimiento

### Crear Índice: `db.collection.createIndex()`

| Acción | Sintaxis |
| --- | --- |
| Índice de campo único | `db.users.createIndex({ email: 1 })` |
| Índice compuesto | `db.users.createIndex({ status: 1, createdAt: -1 })` |
| Índice de texto para búsqueda | `db.posts.createIndex({ title: 'text', content: 'text' })` |
| Índice único | `db.users.createIndex({ email: 1 }, { unique: true })` |

### Gestión de Índices: `getIndexes()`, `dropIndex()`

<!-- quick: db.users.getIndexes() -->

| Acción | Sintaxis |
| --- | --- |
| Listar todos los índices | `db.users.getIndexes()` |
| Eliminar índice específico | `db.users.dropIndex({ email: 1 })` |
| Eliminar índice por nombre | `db.users.dropIndex('email_1')` |
| Eliminar todos los índices excepto _id | `db.users.dropIndexes()` |

### Rendimiento de Consultas: `explain()`

| Acción | Sintaxis |
| --- | --- |
| Explicar ejecución de consulta | `db.users.find({ age: { $gt: 25 } }).explain('executionStats')` |
| Verificar si se utiliza un índice | `db.users.find({ email: 'john@example.com' }).explain()` |

```javascript
// Explicar ejecución de consulta
db.users.find({ age: { $gt: 25 } }).explain('executionStats')
// Verificar si se utiliza un índice
db.users.find({ email: 'john@example.com' }).explain()
// Analizar rendimiento de agregación
db.users
  .aggregate([
    { $match: { status: 'active' } },
    { $group: { _id: '$department', count: { $sum: 1 } } },
  ])
  .explain('executionStats')
```

### Consejos de Rendimiento

| Acción | Sintaxis |
| --- | --- |
| Usar proyección para limitar la transferencia de datos | `db.users.find({ status: 'active' }, { name: 1, email: 1 })` |
| Limitar resultados para un mejor rendimiento | `db.posts.find().sort({ createdAt: -1 }).limit(10)` |
| Usar hint para forzar un índice específico | `db.users.find({ age: 25 }).hint({ age: 1 })` |

## Shell de MongoDB y Conexión

### Conectarse a MongoDB: `mongosh`

| Acción | Sintaxis |
| --- | --- |
| Conectarse a MongoDB local | `mongosh` |
| Conectarse a host y puerto específicos | `mongosh "mongodb://localhost:27017"` |
| Conectarse a servidor remoto | `mongosh "mongodb://username:password@host:port/database"` |
| Conectarse con opciones | `mongosh --host localhost --port 27017` |

### Ayudas del Shell: `help`, `exit`

| Acción | Sintaxis |
| --- | --- |
| Ayuda general | `help` |
| Ayuda específica de la base de datos | `db.help()` |
| Ayuda específica de la colección | `db.users.help()` |
| Salir del shell | `exit` |

### Variables y Configuración del Shell

| Acción | Sintaxis |
| --- | --- |
| Configurar opciones de visualización | `db.users.find().pretty()` |
| Mostrar tiempo de ejecución | `db.users.find({ age: 25 }).explain('executionStats')` |

```javascript
// Establecer variable
var myQuery = { status: 'active' }
db.users.find(myQuery)
// Configurar opciones de visualización
db.users.find().pretty()
// Mostrar tiempo de ejecución
db.users.find({ age: 25 }).explain('executionStats')
// Usar JavaScript en el shell
var user = db.users.findOne({ name: 'John' })
print('User age: ' + user.age)
```

## Importación y Exportación de Datos

### Importar Datos: `mongoimport`

| Acción | Sintaxis |
| --- | --- |
| Carga datos desde archivos JSON, CSV o TSV a MongoDB. | `mongoimport --db mydb --collection users --file users.json` |

```bash
# Importar archivo JSON
mongoimport --db myapp --collection users --file users.json
# Importar archivo CSV
mongoimport --db myapp --collection products \
  --type csv --headerline --file products.csv
# Importar con upsert
mongoimport --db myapp --collection users \
  --file users.json --mode upsert
```

### Exportar Datos: `mongoexport`

| Acción | Sintaxis |
| --- | --- |
| Exporta datos de MongoDB a formato JSON o CSV. | `mongoexport --db mydb --collection users --out users.json` |

```bash
# Exportar a JSON
mongoexport --db myapp --collection users \
  --out users.json
# Exportar a CSV
mongoexport --db myapp --collection users \
  --type csv --fields name,email,age --out users.csv
# Exportar con consulta
mongoexport --db myapp --collection users \
  --query '{"status":"active"}' --out active_users.json
```

### Copia de Seguridad: `mongodump`

| Acción | Sintaxis |
| --- | --- |
| Copia de seguridad de toda la base de datos | `mongodump --db myapp --out /backup/` |
| Copia de seguridad de colección específica | `mongodump --db myapp --collection users --out /backup/` |
| Copia de seguridad con compresión | `mongodump --db myapp --gzip --out /backup/` |

### Restauración: `mongorestore`

| Acción | Sintaxis |
| --- | --- |
| Restaurar base de datos | `mongorestore --db myapp /backup/myapp/` |
| Restaurar con eliminación previa | `mongorestore --db myapp --drop /backup/myapp/` |
| Restaurar copia de seguridad comprimida | `mongorestore --gzip --db myapp /backup/myapp/` |

## Instalación y Configuración de MongoDB

### Servidor Comunitario de MongoDB

| Acción | Sintaxis |
| --- | --- |
| Ubuntu/Debian | `sudo apt-get install -y mongodb-org` |
| Iniciar servicio MongoDB | `sudo systemctl start mongod` |
| Habilitar autoarranque | `sudo systemctl enable mongod` |
| Verificar estado | `sudo systemctl status mongod` |

### Instalación con Docker

| Acción | Sintaxis |
| --- | --- |
| Descargar imagen de MongoDB | `docker pull mongo` |
| Conectarse al contenedor | `docker exec -it mongodb mongosh` |

```bash
# Descargar imagen de MongoDB
docker pull mongo
# Ejecutar contenedor MongoDB
docker run --name mongodb -d \
  -p 27017:27017 \
  -v mongodb_data:/data/db \
  mongo
# Conectarse al contenedor
docker exec -it mongodb mongosh
```

### MongoDB Compass (GUI)

| Acción | Sintaxis |
| --- | --- |
| Instala y utiliza la herramienta GUI oficial de MongoDB. | `mongodb://localhost:27017` |

```bash
# Descargar desde mongodb.com
# Conectar usando cadena de conexión
mongodb://localhost:27017
# Características disponibles:
# - Constructor visual de consultas
# - Análisis de esquemas
# - Monitoreo de rendimiento
# - Gestión de índices
```

## Configuración y Seguridad

### Autenticación: Crear Usuarios

| Acción | Sintaxis |
| --- | --- |
| Configura usuarios de base de datos con roles y permisos adecuados. | `mongosh --username user --authenticationDatabase admin` |

```javascript
// Crear usuario administrador
use admin
db.createUser({
  user: "admin",
  pwd: "securepassword",
  roles: [{role: "root", db: "admin"}]
})
// Crear usuario de base de datos
use myapp
db.createUser({
  user: "appuser",
  pwd: "password123",
  roles: [{role: "readWrite", db: "myapp"}]
})
```

### Habilitar Autenticación

| Acción | Sintaxis |
| --- | --- |
| Reiniciar MongoDB | `sudo systemctl restart mongod` |
| Conectarse con autenticación | `mongosh -u admin -p --authenticationDatabase admin` |

```bash
# Editar /etc/mongod.conf
security:
  authorization: enabled
# Reiniciar MongoDB
sudo systemctl restart mongod
# Conectarse con autenticación
mongosh -u admin -p --authenticationDatabase admin
```

### Conjuntos de Réplicas: `rs.initiate()`

| Acción | Sintaxis |
| --- | --- |
| Configura conjuntos de réplicas para alta disponibilidad. | `rs.status()` |

```javascript
// Inicializar conjunto de réplicas
rs.initiate({
  _id: 'myReplicaSet',
  members: [
    { _id: 0, host: 'mongodb1:27017' },
    { _id: 1, host: 'mongodb2:27017' },
    { _id: 2, host: 'mongodb3:27017' },
  ],
})
// Verificar estado del conjunto de réplicas
rs.status()
```

### Opciones de Configuración

| Acción | Sintaxis |
| --- | --- |
| Configuraciones comunes de MongoDB. | `mongod --config /etc/mongod.conf` |

```yaml
# Ejemplo de mongod.conf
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

## Manejo de Errores y Depuración

### Errores Comunes y Soluciones

| Acción | Sintaxis |
| --- | --- |
| Verificar si MongoDB se está ejecutando | `sudo systemctl status mongod` |
| Verificar disponibilidad del puerto | `netstat -tuln \| grep 27017` |

```javascript
// Errores de conexión
// Verificar si MongoDB se está ejecutando
sudo systemctl status mongod
// Verificar disponibilidad del puerto
netstat -tuln | grep 27017
// Manejo de error de clave duplicada
try {
  db.users.insertOne({email: "existing@example.com"})
} catch (e) {
  if (e.code === 11000) {
    print("Email already exists")
  }
}
```

### Monitoreo: `db.currentOp()`, `db.serverStatus()`

| Acción | Sintaxis |
| --- | --- |
| Revisar operaciones actuales | `db.currentOp()` |
| Matar operación de larga duración | `db.killOp(operationId)` |
| Estado del servidor | `db.serverStatus()` |
| Estadísticas de conexión | `db.runCommand({ connPoolStats: 1 })` |

### Perfilado: `db.setProfilingLevel()`

| Acción | Sintaxis |
| --- | --- |
| Habilitar perfilado para operaciones lentas (>100ms) | `db.setProfilingLevel(1, { slowms: 100 })` |
| Habilitar perfilado para todas las operaciones | `db.setProfilingLevel(2)` |
| Ver datos del perfilador | `db.system.profile.find().sort({ ts: -1 }).limit(5)` |
| Deshabilitar perfilado | `db.setProfilingLevel(0)` |

## Operaciones Avanzadas

### Transacciones: `session.startTransaction()`

| Acción | Sintaxis |
| --- | --- |
| Utiliza transacciones de múltiples documentos para la consistencia de los datos. | `const session = db.getMongo().startSession()` |

```javascript
// Iniciar sesión y transacción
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

### Flujos de Cambio: `db.collection.watch()`

| Acción | Sintaxis |
| --- | --- |
| Observa cambios en tiempo real en las colecciones. | `db.users.watch()` |

```javascript
// Observar cambios en la colección
const changeStream = db.users.watch()
changeStream.on('change', (change) => {
  console.log('Change detected:', change)
})
// Observar con filtro
const pipeline = [{ $match: { operationType: 'insert' } }]
const changeStream = db.users.watch(pipeline)
```

## Enlaces Relevantes

- [Hoja de Trucos de Base de Datos](./database.md)
- [Hoja de Trucos de MySQL](./mysql.md)
- [Hoja de Trucos de PostgreSQL](./postgresql.md)
- [Hoja de Trucos de Redis](./redis.md)
- [Hoja de Trucos de SQLite](./sqlite.md)
- [Hoja de Trucos de Python](https://labex.io/pythoncheatsheet/es)
- [Hoja de Trucos de JavaScript](./javascript.md)
- [Hoja de Trucos de Docker](./docker.md)
- [Hoja de Trucos de DevOps](./devops.md)
