---
reference: syntax
title: 'MongoDB Cheat Sheet | LabEx'
description: 'Explore databases and collections in mongosh, filter documents and choose which fields to return. Replace users with your collection name.'
pdfUrl: '/cheatsheets/pdf/mongodb-cheatsheet.pdf'
---

# MongoDB Cheat Sheet

> [Learn MongoDB with Hands-On Labs](https://labex.io/learn/mongodb)
>
> Learn MongoDB NoSQL database management through hands-on labs and real-world scenarios. LabEx provides comprehensive MongoDB courses covering essential operations, document queries, aggregation pipelines, indexing strategies, and advanced techniques. Master MongoDB's document-based data model to build scalable and flexible database applications.

## Database & Collection Management

### Show Databases: `show dbs`

<!-- quick: show dbs -->

| Task | Syntax |
| --- | --- |
| Show all databases | `show dbs` |
| Show current database | `db` |
| Get database stats | `db.stats()` |
| Get database help | `db.help()` |

### Use Database: `use database_name`

| Task | Syntax |
| --- | --- |
| Switch to a specific database (creates if doesn't exist). | `use mydb` |

```javascript
// Switch to myapp database
use myapp
// Create database by inserting data
use newdb
db.users.insertOne({name: "John"})
```

:::quiz mongodb-use-1
What happens when you run `use newdb` in MongoDB?

- [ ] It immediately creates the database
- [x] It switches to the database (creates it when you first insert data)
- [ ] It deletes the database
- [ ] It shows all collections in the database

The `use` command switches to a database, but MongoDB doesn't create the database until you insert the first document. This is a lazy creation approach.
:::

### Drop Database: `db.dropDatabase()`

| Task | Syntax |
| --- | --- |
| Delete the current database and all its collections. | `db.dropDatabase()` |

```javascript
// Drop current database
db.dropDatabase()
// Confirm with database name
use myapp
db.dropDatabase()
```

### Show Collections: `show collections`

<!-- quick: show collections -->

| Task | Syntax |
| --- | --- |
| Show all collections | `show collections` |
| Alternative method | `db.runCommand("listCollections")` |

### Create Collection: `db.createCollection()`

| Task | Syntax |
| --- | --- |
| Create a new collection with optional configuration. | `db.createCollection("users")` |

```javascript
// Create simple collection
db.createCollection('users')
// Create with options
db.createCollection('logs', {
  capped: true,
  size: 1000000,
  max: 1000,
})
```

### Drop Collection: `db.collection.drop()`

| Task | Syntax |
| --- | --- |
| Drop users collection | `db.users.drop()` |
| Check if collection was dropped | `show collections` |

## Document Structure & Info

### Collection Stats: `db.collection.stats()`

<!-- quick: db.users.stats() -->

| Task | Syntax |
| --- | --- |
| Collection statistics | `db.users.stats()` |
| Count documents | `db.users.countDocuments()` |
| Estimated count (faster) | `db.users.estimatedDocumentCount()` |
| Check collection indexes | `db.users.getIndexes()` |

### Sample Documents: `db.collection.findOne()`

| Task | Syntax |
| --- | --- |
| Get one document | `db.users.findOne()` |
| Get specific document | `db.users.findOne({ name: 'John' })` |
| Get document with all fields shown | `db.users.findOne({}, { _id: 0 })` |

### Explore Data: `db.collection.find().limit()`

| Task | Syntax |
| --- | --- |
| First 5 documents | `db.users.find().limit(5)` |
| Skip and limit (pagination) | `db.users.find().skip(10).limit(5)` |
| Pretty format | `db.users.find().pretty()` |

## Document Insertion (Create)

### Insert One: `db.collection.insertOne()`

| Task | Syntax |
| --- | --- |
| Add a single document to a collection. | `db.users.insertOne({ name: "Ada" })` |

```javascript
// Insert single document
db.users.insertOne({
  name: 'John Doe',
  age: 30,
  email: 'john@example.com',
})
// Insert with custom _id
db.users.insertOne({
  _id: 'custom_id_123',
  name: 'Jane Doe',
  status: 'active',
})
```

:::quiz mongodb-insert-1
What does `db.users.insertOne()` return?

- [x] An acknowledgment object with the inserted document's _id
- [ ] The inserted document
- [ ] Nothing
- [ ] The number of documents inserted

`insertOne()` returns an acknowledgment object containing `acknowledged: true` and `insertedId` with the `_id` of the inserted document (or the custom `_id` if provided).
:::

### Insert Many: `db.collection.insertMany()`

| Task | Syntax |
| --- | --- |
| Add multiple documents in a single operation. | `db.users.insertMany([{ name: "Ada" }, { name: "Sam" }])` |

```javascript
// Insert multiple documents
db.users.insertMany([
  { name: 'Alice', age: 25 },
  { name: 'Bob', age: 35 },
  { name: 'Charlie', age: 28 },
])
// Insert with options
db.users.insertMany(
  [
    { name: 'Dave', age: 40 },
    { name: 'Eve', age: 22 },
  ],
  { ordered: false },
)
```

### Insert with Date: `new Date()`

| Task | Syntax |
| --- | --- |
| Add documents with timestamp fields. | `db.logs.insertOne({ createdAt: new Date() })` |

```javascript
// Insert with current date
db.posts.insertOne({
  title: 'My Blog Post',
  content: 'Post content here',
  createdAt: new Date(),
  publishDate: ISODate('2024-01-15'),
})
```

### Insert Nested Documents

| Task | Syntax |
| --- | --- |
| Add documents with embedded objects and arrays. | `db.users.insertOne({ address: { city: "Paris" } })` |

```javascript
// Insert with nested objects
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

## Document Querying (Read)

### Basic Find: `db.collection.find()`

<!-- quick: db.users.find().limit(10) -->

| Task | Syntax |
| --- | --- |
| Find all documents | `db.users.find()` |
| Find with condition | `db.users.find({ age: 30 })` |
| Find with multiple conditions (AND) | `db.users.find({ age: 30, status: 'active' })` |
| Find with OR condition | `db.users.find({ $or: [{ age: 25 }, { age: 30 }] })` |

### Projection: `db.collection.find({}, {})`

<!-- quick: db.users.find({}, {name: 1, _id: 0}) -->

| Task | Syntax |
| --- | --- |
| Include specific fields | `db.users.find({}, { name: 1, age: 1 })` |
| Exclude specific fields | `db.users.find({}, { password: 0, _id: 0 })` |
| Nested field projection | `db.users.find({}, { 'address.city': 1 })` |

### Query Operators: `$gt`, `$lt`, `$in`, etc.

| Task | Syntax |
| --- | --- |
| Greater than, less than | `db.users.find({ age: { $gt: 25, $lt: 40 } })` |
| In array | `db.users.find({ status: { $in: ['active', 'pending'] } })` |
| Not equal | `db.users.find({ status: { $ne: 'inactive' } })` |
| Exists | `db.users.find({ email: { $exists: true } })` |

:::quiz mongodb-query-1
What does `$gt` mean in MongoDB queries?

- [ ] Greater than or equal to
- [x] Greater than
- [ ] Group by
- [ ] Get total

`$gt` is a comparison operator that means "greater than". It's used in queries like `{ age: { $gt: 25 } }` to find documents where the age field is greater than 25.
:::

### Text Search: `$text`, `$regex`

| Task | Syntax |
| --- | --- |
| Text search (requires text index) | `db.posts.find({ $text: { $search: 'mongodb tutorial' } })` |
| Regex search | `db.users.find({ name: { $regex: '^John', $options: 'i' } })` |
| Case-insensitive search | `db.users.find({ email: { $regex: '@gmail.com$' } })` |

## Document Updates

### Update One: `db.collection.updateOne()`

| Task | Syntax |
| --- | --- |
| Modify the first document that matches the query. | `db.users.updateOne({ id: 1 }, { $set: { active: true } })` |

```javascript
// Update single field
db.users.updateOne({ name: 'John Doe' }, { $set: { age: 31 } })
// Update multiple fields
db.users.updateOne(
  { _id: ObjectId('...') },
  { $set: { age: 31, status: 'updated' } },
)
// Upsert (insert if not found)
db.users.updateOne(
  { name: 'New User' },
  { $set: { age: 25 } },
  { upsert: true },
)
```

### Update Many: `db.collection.updateMany()`

| Task | Syntax |
| --- | --- |
| Update multiple documents | `db.users.updateMany({ status: 'inactive' }, { $set: { status: 'archived' } })` |
| Increment values | `db.posts.updateMany({ category: 'tech' }, { $inc: { views: 1 } })` |

### Update Operators: `$set`, `$unset`, `$push`

| Task | Syntax |
| --- | --- |
| Push to array | `db.users.updateOne({ name: 'John' }, { $push: { hobbies: 'gaming' } })` |
| Pull from array | `db.users.updateOne({ name: 'John' }, { $pull: { hobbies: 'reading' } })` |

```javascript
// Set and unset fields
db.users.updateOne(
  { name: 'John' },
  { $set: { lastLogin: new Date() }, $unset: { temp: '' } },
)
// Push to array
db.users.updateOne({ name: 'John' }, { $push: { hobbies: 'gaming' } })
// Pull from array
db.users.updateOne({ name: 'John' }, { $pull: { hobbies: 'reading' } })
```

:::quiz mongodb-update-1
What does `$set` do in MongoDB update operations?

- [ ] Deletes a field
- [ ] Adds an element to an array
- [x] Sets the value of a field
- [ ] Removes an element from an array

The `$set` operator sets the value of a field in a document. If the field doesn't exist, it creates it. If it exists, it updates the value.
:::

### Replace Document: `db.collection.replaceOne()`

| Task | Syntax |
| --- | --- |
| Replace an entire document except the \_id field. | `db.users.replaceOne({ id: 1 }, { id: 1, name: "Ada" })` |

```javascript
// Replace entire document
db.users.replaceOne(
  { name: 'John Doe' },
  {
    name: 'John Smith',
    age: 35,
    email: 'johnsmith@example.com',
  },
)
```

## Data Aggregation

### Basic Aggregation: `db.collection.aggregate()`

| Task | Syntax |
| --- | --- |
| Process data through aggregation pipeline stages. | `db.users.aggregate([{ $match: { active: true } }])` |

```javascript
// Group and count
db.users.aggregate([{ $group: { _id: '$status', count: { $sum: 1 } } }])
// Match and group
db.orders.aggregate([
  { $match: { status: 'completed' } },
  { $group: { _id: '$customerId', total: { $sum: '$amount' } } },
])
```

### Common Stages: `$match`, `$group`, `$sort`

| Task | Syntax |
| --- | --- |
| Use pipeline stages to transform and analyze data. | `db.users.aggregate([{ $sort: { age: 1 } }, { $limit: 10 }])` |

```javascript
// Complex aggregation pipeline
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

### Aggregation Operators: `$sum`, `$avg`, `$max`

| Task | Syntax |
| --- | --- |
| Calculate statistical values and perform mathematical operations. | `db.users.aggregate([{ $group: { _id: "$city", n: { $sum: 1 } } }])` |

```javascript
// Statistical operations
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

### Projection Stage: `$project`

| Task | Syntax |
| --- | --- |
| Transform document structure and create calculated fields. | `db.users.aggregate([{ $project: { name: 1, _id: 0 } }])` |

```javascript
// Project and calculate fields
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

## Document Deletion

### Delete One: `db.collection.deleteOne()`

| Task | Syntax |
| --- | --- |
| Delete single document | `db.users.deleteOne({ name: 'John Doe' })` |
| Delete by ID | `db.users.deleteOne({ _id: ObjectId('...') })` |
| Delete with condition | `db.posts.deleteOne({ status: 'draft', author: 'unknown' })` |

### Delete Many: `db.collection.deleteMany()`

| Task | Syntax |
| --- | --- |
| Delete multiple documents | `db.users.deleteMany({ status: 'inactive' })` |
| Delete all documents (be careful!) | `db.temp_collection.deleteMany({})` |

```javascript
// Delete multiple documents
db.users.deleteMany({ status: 'inactive' })
// Delete all documents (be careful!)
db.temp_collection.deleteMany({})
// Delete with date condition
db.logs.deleteMany({
  createdAt: { $lt: new Date('2024-01-01') },
})
```

### Find and Delete: `db.collection.findOneAndDelete()`

| Task | Syntax |
| --- | --- |
| Find and delete | `const deletedDoc = db.users.findOneAndDelete({ status: 'pending' })` |
| Find and delete with options | `db.queue.findOneAndDelete({ processed: false }, { sort: { priority: -1 } })` |

## Indexing & Performance

### Create Index: `db.collection.createIndex()`

| Task | Syntax |
| --- | --- |
| Single field index | `db.users.createIndex({ email: 1 })` |
| Compound index | `db.users.createIndex({ status: 1, createdAt: -1 })` |
| Text index for search | `db.posts.createIndex({ title: 'text', content: 'text' })` |
| Unique index | `db.users.createIndex({ email: 1 }, { unique: true })` |

### Index Management: `getIndexes()`, `dropIndex()`

<!-- quick: db.users.getIndexes() -->

| Task | Syntax |
| --- | --- |
| List all indexes | `db.users.getIndexes()` |
| Drop specific index | `db.users.dropIndex({ email: 1 })` |
| Drop index by name | `db.users.dropIndex('email_1')` |
| Drop all indexes except _id | `db.users.dropIndexes()` |

### Query Performance: `explain()`

| Task | Syntax |
| --- | --- |
| Explain query execution | `db.users.find({ age: { $gt: 25 } }).explain('executionStats')` |
| Check if index is used | `db.users.find({ email: 'john@example.com' }).explain()` |

```javascript
// Explain query execution
db.users.find({ age: { $gt: 25 } }).explain('executionStats')
// Check if index is used
db.users.find({ email: 'john@example.com' }).explain()
// Analyze aggregation performance
db.users
  .aggregate([
    { $match: { status: 'active' } },
    { $group: { _id: '$department', count: { $sum: 1 } } },
  ])
  .explain('executionStats')
```

### Performance Tips

| Task | Syntax |
| --- | --- |
| Use projection to limit data transfer | `db.users.find({ status: 'active' }, { name: 1, email: 1 })` |
| Limit results for better performance | `db.posts.find().sort({ createdAt: -1 }).limit(10)` |
| Use hint to force specific index | `db.users.find({ age: 25 }).hint({ age: 1 })` |

## MongoDB Shell & Connection

### Connect to MongoDB: `mongosh`

| Task | Syntax |
| --- | --- |
| Connect to local MongoDB | `mongosh` |
| Connect to specific host and port | `mongosh "mongodb://localhost:27017"` |
| Connect to remote server | `mongosh "mongodb://username:password@host:port/database"` |
| Connect with options | `mongosh --host localhost --port 27017` |

### Shell Helpers: `help`, `exit`

| Task | Syntax |
| --- | --- |
| General help | `help` |
| Database specific help | `db.help()` |
| Collection specific help | `db.users.help()` |
| Exit shell | `exit` |

### Shell Variables and Settings

| Task | Syntax |
| --- | --- |
| Configure display options | `db.users.find().pretty()` |
| Show execution time | `db.users.find({ age: 25 }).explain('executionStats')` |

```javascript
// Set variable
var myQuery = { status: 'active' }
db.users.find(myQuery)
// Configure display options
db.users.find().pretty()
// Show execution time
db.users.find({ age: 25 }).explain('executionStats')
// Use JavaScript in shell
var user = db.users.findOne({ name: 'John' })
print('User age: ' + user.age)
```

## Data Import & Export

### Import Data: `mongoimport`

| Task | Syntax |
| --- | --- |
| Load data from JSON, CSV, or TSV files into MongoDB. | `mongoimport --db mydb --collection users --file users.json` |

```bash
# Import JSON file
mongoimport --db myapp --collection users --file users.json
# Import CSV file
mongoimport --db myapp --collection products \
  --type csv --headerline --file products.csv
# Import with upsert
mongoimport --db myapp --collection users \
  --file users.json --mode upsert
```

### Export Data: `mongoexport`

| Task | Syntax |
| --- | --- |
| Export MongoDB data to JSON or CSV format. | `mongoexport --db mydb --collection users --out users.json` |

```bash
# Export to JSON
mongoexport --db myapp --collection users \
  --out users.json
# Export to CSV
mongoexport --db myapp --collection users \
  --type csv --fields name,email,age --out users.csv
# Export with query
mongoexport --db myapp --collection users \
  --query '{"status":"active"}' --out active_users.json
```

### Backup: `mongodump`

| Task | Syntax |
| --- | --- |
| Backup entire database | `mongodump --db myapp --out /backup/` |
| Backup specific collection | `mongodump --db myapp --collection users --out /backup/` |
| Backup with compression | `mongodump --db myapp --gzip --out /backup/` |

### Restore: `mongorestore`

| Task | Syntax |
| --- | --- |
| Restore database | `mongorestore --db myapp /backup/myapp/` |
| Restore with drop | `mongorestore --db myapp --drop /backup/myapp/` |
| Restore compressed backup | `mongorestore --gzip --db myapp /backup/myapp/` |

## MongoDB Installation & Setup

### MongoDB Community Server

| Task | Syntax |
| --- | --- |
| Ubuntu/Debian | `sudo apt-get install -y mongodb-org` |
| Start MongoDB service | `sudo systemctl start mongod` |
| Enable auto-start | `sudo systemctl enable mongod` |
| Check status | `sudo systemctl status mongod` |

### Docker Installation

| Task | Syntax |
| --- | --- |
| Pull MongoDB image | `docker pull mongo` |
| Connect to container | `docker exec -it mongodb mongosh` |

```bash
# Pull MongoDB image
docker pull mongo
# Run MongoDB container
docker run --name mongodb -d \
  -p 27017:27017 \
  -v mongodb_data:/data/db \
  mongo
# Connect to container
docker exec -it mongodb mongosh
```

### MongoDB Compass (GUI)

| Task | Syntax |
| --- | --- |
| Install and use MongoDB's official GUI tool. | `mongodb://localhost:27017` |

```bash
# Download from mongodb.com
# Connect using connection string
mongodb://localhost:27017
# Features available:
# - Visual query builder
# - Schema analysis
# - Performance monitoring
# - Index management
```

## Configuration & Security

### Authentication: Create Users

| Task | Syntax |
| --- | --- |
| Set up database users with proper roles and permissions. | `mongosh --username user --authenticationDatabase admin` |

```javascript
// Create admin user
use admin
db.createUser({
  user: "admin",
  pwd: "securepassword",
  roles: [{role: "root", db: "admin"}]
})
// Create database user
use myapp
db.createUser({
  user: "appuser",
  pwd: "password123",
  roles: [{role: "readWrite", db: "myapp"}]
})
```

### Enable Authentication

| Task | Syntax |
| --- | --- |
| Restart MongoDB | `sudo systemctl restart mongod` |
| Connect with authentication | `mongosh -u admin -p --authenticationDatabase admin` |

```bash
# Edit /etc/mongod.conf
security:
  authorization: enabled
# Restart MongoDB
sudo systemctl restart mongod
# Connect with authentication
mongosh -u admin -p --authenticationDatabase admin
```

### Replica Sets: `rs.initiate()`

| Task | Syntax |
| --- | --- |
| Set up replica sets for high availability. | `rs.status()` |

```javascript
// Initialize replica set
rs.initiate({
  _id: 'myReplicaSet',
  members: [
    { _id: 0, host: 'mongodb1:27017' },
    { _id: 1, host: 'mongodb2:27017' },
    { _id: 2, host: 'mongodb3:27017' },
  ],
})
// Check replica set status
rs.status()
```

### Configuration Options

| Task | Syntax |
| --- | --- |
| Common MongoDB configuration settings. | `mongod --config /etc/mongod.conf` |

```yaml
# mongod.conf example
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

## Error Handling & Debugging

### Common Errors and Solutions

| Task | Syntax |
| --- | --- |
| Check if MongoDB is running | `sudo systemctl status mongod` |
| Check port availability | `netstat -tuln \| grep 27017` |

```javascript
// Connection errors
// Check if MongoDB is running
sudo systemctl status mongod
// Check port availability
netstat -tuln | grep 27017
// Duplicate key error handling
try {
  db.users.insertOne({email: "existing@example.com"})
} catch (e) {
  if (e.code === 11000) {
    print("Email already exists")
  }
}
```

### Monitoring: `db.currentOp()`, `db.serverStatus()`

| Task | Syntax |
| --- | --- |
| Check current operations | `db.currentOp()` |
| Kill long-running operation | `db.killOp(operationId)` |
| Server status | `db.serverStatus()` |
| Connection stats | `db.runCommand({ connPoolStats: 1 })` |

### Profiling: `db.setProfilingLevel()`

| Task | Syntax |
| --- | --- |
| Enable profiling for slow operations (>100ms) | `db.setProfilingLevel(1, { slowms: 100 })` |
| Enable profiling for all operations | `db.setProfilingLevel(2)` |
| View profiler data | `db.system.profile.find().sort({ ts: -1 }).limit(5)` |
| Disable profiling | `db.setProfilingLevel(0)` |

## Advanced Operations

### Transactions: `session.startTransaction()`

| Task | Syntax |
| --- | --- |
| Use multi-document transactions for data consistency. | `const session = db.getMongo().startSession()` |

```javascript
// Start session and transaction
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

### Change Streams: `db.collection.watch()`

| Task | Syntax |
| --- | --- |
| Watch for real-time changes in collections. | `db.users.watch()` |

```javascript
// Watch collection changes
const changeStream = db.users.watch()
changeStream.on('change', (change) => {
  console.log('Change detected:', change)
})
// Watch with filter
const pipeline = [{ $match: { operationType: 'insert' } }]
const changeStream = db.users.watch(pipeline)
```

## Relevant Links

- [Database Cheat Sheet](./database.md)
- [MySQL Cheat Sheet](./mysql.md)
- [PostgreSQL Cheat Sheet](./postgresql.md)
- [Redis Cheat Sheet](./redis.md)
- [SQLite Cheat Sheet](./sqlite.md)
- [Python Cheat Sheet](https://labex.io/pythoncheatsheet/)
- [JavaScript Cheat Sheet](./javascript.md)
- [Docker Cheat Sheet](./docker.md)
- [DevOps Cheat Sheet](./devops.md)
