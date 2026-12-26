# MiniSQL — SQL Commands Reference

## مرجع أوامر SQL في قاعدة بيانات MiniSQL

**How to read / كيف تقرأ هذا الملف:**

- **EN** = Easy English explanation
- **AR** = شرح بالعربية الفصحى
- **HOW** = How it works inside / كيف يعمل من الداخل

> **IMPORTANT RULE / قاعدة مهمة**
>
> **EN:** The first column is the shard key. It must be a number. It decides which server owns the row.
>
> **AR:** العمود الأول هو مفتاح التقسيم، ويجب أن يكون رقما. وهو الذي يقرر أي خادم يملك الصف.

---

## 1. `AUTH`

```sql
AUTH id password [totp_code]
AUTH khalid secret123
AUTH admin adminsecret 483920
```

- **EN:** Log in. Must be the first line after connecting. Admin with TOTP must add the 6-digit code.
- **AR:** تسجيل الدخول، ويجب أن يكون أول سطر بعد الاتصال. المدير الذي فعّل TOTP يضيف الرمز المكون من ستة أرقام.
- **HOW:** The server hashes the password with PBKDF2 and compares it with the stored hash. It never stores the real password. / يهشم الخادم كلمة السر ويقارنها بالبصمة المخزنة، ولا يخزن كلمة السر الحقيقية أبدا.

---

## 2. `CREATE TABLE`

```sql
CREATE TABLE name (col TYPE, col TYPE, ...)
CREATE TABLE products (id INT, name TEXT, price INT);
```

- **EN:** Make a new table with columns. Types: `INT` and `TEXT`.
- **AR:** إنشاء جدول جديد بأعمدة، والأنواع هي `INT` و`TEXT`.
- **HOW:** Creates a file `products.tbl` and broadcasts the command to every server, so all nodes know the table. / ينشئ ملفا للجدول ويبث الأمر إلى كل الخوادم حتى تعرف كل العقد الجدول.

---

## 3. `INSERT`

```sql
INSERT INTO table VALUES (v1, 'text', v3)
INSERT INTO products VALUES (1, 'Phone', 2500);
```

- **EN:** Add one row. Text goes between single quotes.
- **AR:** إضافة صف واحد، والنص يوضع بين علامتي اقتباس مفردتين.
- **HOW:** The first value chooses the owner server. The row is written to WAL first, then to a page, then copied to the replica server, then logged with an LSN. / القيمة الأولى تختار الخادم المالك، ويكتب الصف في سجل WAL أولا، ثم في صفحة، ثم ينسخ إلى الخادم الاحتياطي، ثم يسجل برقم LSN.

---

## 4. `SELECT`

```sql
SELECT * FROM table
SELECT col1, col2 FROM table
SELECT * FROM table WHERE col = value

SELECT * FROM products;
SELECT name, price FROM products WHERE id = 1;
SELECT * FROM products WHERE price > 1000;
```

- **EN:** Read rows. `*` means all columns. `WHERE` filters rows. Operators: `=` `>` `<` `>=` `<=` `!=`
- **AR:** قراءة الصفوف، وعلامة `*` تعني كل الأعمدة، و`WHERE` تصفي الصفوف حسب شرط.
- **HOW:** With `WHERE` on the first column, only the owner server answers. Without it, every server answers for its part and results are joined together. / مع شرط على العمود الأول يجيب الخادم المالك فقط، وبدونه يجيب كل خادم عن جزئه وتجمع النتائج.

---

## 5. `UPDATE`

```sql
UPDATE table SET col = value WHERE col = value
UPDATE products SET price = 2300 WHERE id = 1;
```

- **EN:** Change a value in rows that match `WHERE`.
- **AR:** تغيير قيمة في الصفوف التي تطابق شرط `WHERE`.
- **HOW:** Routed to the owner server like `INSERT`, written to WAL, applied, copied to the replica, logged. / يوجه إلى الخادم المالك مثل `INSERT`، ويكتب في WAL، ويطبق، وينسخ، ويسجل في سجل العمليات.

---

## 6. `DELETE`

```sql
DELETE FROM table WHERE col = value
DELETE FROM products WHERE id = 1;
```

- **EN:** Delete rows that match `WHERE`.
- **AR:** حذف الصفوف التي تطابق شرط `WHERE`.
- **HOW:** The row is marked deleted in its page. `VACUUM` later removes the empty space for real. / يعلم الصف كمحذوف في صفحته، وأمر `VACUUM` يزيل الفراغ نهائيا فيما بعد.

---

## 7. `CREATE INDEX`

```sql
CREATE INDEX ON table (column)
CREATE INDEX ON products (price);
```

- **EN:** Build a B-tree index to find rows faster.
- **AR:** بناء فهرس B-tree للعثور على الصفوف بسرعة أكبر.
- **HOW:** Without an index the server scans every row. With an index it walks the tree: log steps only. / بدون فهرس يفحص الخادم كل الصفوف، وبالفهرس يمشي في الشجرة بخطوات لوغاريتمية فقط.

---

## 8. `DROP TABLE`

```sql
DROP TABLE name
DROP TABLE products;
```

- **EN:** Delete the whole table and its data.
- **AR:** حذف الجدول كاملا مع بياناته.
- **HOW:** Removes the table file on every server. / يحذف ملف الجدول من كل الخوادم.

---

## 9. Transactions: `BEGIN` / `COMMIT` / `ROLLBACK`

```sql
BEGIN;
INSERT INTO products VALUES (2, 'Mouse', 150);
UPDATE products SET price = 140 WHERE id = 2;
COMMIT;
```

- **EN:** `BEGIN` starts a transaction. `COMMIT` saves all. `ROLLBACK` cancels all, as if nothing happened.
- **AR:** `BEGIN` تبدأ معاملة، و`COMMIT` تثبت كل شيء، و`ROLLBACK` تلغي كل شيء كأن شيئا لم يحدث.
- **HOW:** `BEGIN` takes a snapshot copy of the tables. `ROLLBACK` restores that copy. `COMMIT` keeps changes. / `BEGIN` تأخذ نسخة لقطة من الجداول، و`ROLLBACK` تسترجعها، و`COMMIT` تبقي التغييرات.

---

## 10. `CREATE USER`

```sql
CREATE USER id password [ADMIN]
CREATE USER khalid secret123;
CREATE USER sara pass456 ADMIN;
```

- **EN:** Admin only. Create an account with id and password.
- **AR:** للمدير فقط، إنشاء حساب بمعرف وكلمة سر.
- **HOW:** The id is permanent. Only the password hash is stored. Broadcast to all servers. / المعرف ثابت لا يتغير، وتخزن بصمة كلمة السر فقط، ويبث الأمر إلى كل الخوادم.

---

## 11. `PASSWD`

```sql
PASSWD newpassword
PASSWD id newpassword        -- admin only

PASSWD mynewpass;
PASSWD khalid resetpass;
```

- **EN:** Change your own password. Admin can reset anyone. Nobody can change an id.
- **AR:** تغيير كلمة سرك أنت، والمدير يستطيع تصفير كلمة سر أي عميل، ولا أحد يستطيع تغيير المعرف.
- **HOW:** New salt, new hash, version number +1, broadcast to all servers with the id written explicitly. / ملح جديد وبصمة جديدة ورقم نسخة يزداد، ويبث إلى كل الخوادم بالمعرف صريحا.

---

## 12. `DROP USER`

```sql
DROP USER id
DROP USER khalid;
```

- **EN:** Admin only. Delete an account.
- **AR:** للمدير فقط، حذف حساب.
- **HOW:** Leaves a tombstone mark `DELUSER` with a version, so a returning server cannot bring the user back. / يترك علامة شاهد قبر برقم نسخة حتى لا يعيد خادم راجع إحياء الحساب المحذوف.

---

## 13. `TOTP ON` / `TOTP OFF`

```sql
TOTP ON;
TOTP OFF;
```

- **EN:** Admin only. Turn on the 6-digit code second factor. It prints a secret for authenticator apps.
- **AR:** للمدير فقط، تفعيل عامل التحقق الثاني برمز من ستة أرقام، ويطبع سرا لتطبيقات المصادقة.
- **HOW:** Same secret is sent to all servers with `SETTOTP`, so the code works on every node. / يرسل السر نفسه إلى كل الخوادم حتى يعمل الرمز في أي عقدة.

---

## 14. `KEY`

```sql
KEY password
KEY mysecretkey;
```

- **EN:** Turn on AES-256 encryption for data files.
- **AR:** تفعيل تشفير AES-256 لملفات البيانات.
- **HOW:** The key is derived from the password with PBKDF2. Pages are encrypted before writing to disk. / يشتق المفتاح من كلمة السر، وتشفر الصفحات قبل كتابتها على القرص.

---

## 15. `LOCK` / `UNLOCK`

```sql
LOCK table READ
LOCK table WRITE
UNLOCK table

LOCK products WRITE;
UNLOCK products;
```

- **EN:** Lock a table so other sessions wait or cannot write.
- **AR:** قفل جدول حتى تنتظر الجلسات الأخرى أو لا تكتب.
- **HOW:** The lock table remembers owner session and mode. / يقيد جدول الأقفال الجلسة المالكة ونوع القفل.

---

## 16. `SAVE`

```sql
SAVE;
```

- **EN:** Flush all pages from cache to disk now.
- **AR:** كتابة كل الصفحات من الذاكرة المؤقتة إلى القرص الآن.
- **HOW:** Normally pages are cached for speed. `SAVE` forces them to disk, like a checkpoint in PostgreSQL. / عادة تحفظ الصفحات في الذاكرة للسرعة، و`SAVE` يجبرها على القرص مثل نقطة الحفظ.

---

## 17. `VACUUM`

```sql
VACUUM;
```

- **EN:** Remove deleted rows and empty space, shrink files.
- **AR:** إزالة الصفوف المحذوفة والفراغ وتصغير الملفات.
- **HOW:** Rewrites each table file with live rows only, same idea as `VACUUM` in PostgreSQL. / يعيد كتابة كل ملف جدول بالصفوف الحية فقط، وهي الفكرة نفسها في PostgreSQL.

---

## 18. `QUIT`

```sql
QUIT
```

- **EN:** Close the connection cleanly.
- **AR:** إغلاق الاتصال بشكل نظيف.

---

## Not Supported Yet / غير مدعوم بعد

| Command | Status |
| --- | --- |
| `JOIN` | Not in the engine yet / ليس في المحرك بعد |
| `GROUP BY` | Not in the engine yet / ليس في المحرك بعد |
| `ORDER BY` | Not in the engine yet / ليس في المحرك بعد |
| `LIMIT` | Not in the engine yet / ليس في المحرك بعد |
| `COUNT` | Not in the engine yet / ليس في المحرك بعد |
| `UNIQUE` | Not in the engine yet / ليس في المحرك بعد |
| `PRIMARY KEY` | Not in the engine yet / ليس في المحرك بعد |

> **EN:** These words are not in the engine yet. Do not use them.
>
> **AR:** هذه الكلمات ليست في المحرك بعد، فلا تستعملها.

---

## Internal Commands / أوامر داخلية بين الخوادم فقط

| Command | Used for / يستعمل من أجل |
| --- | --- |
| `FWD` | Forward a statement to the owner / توجيه أمر إلى المالك |
| `REPL` | Copy a write to the replica / نسخ كتابة إلى الاحتياطي |
| `PROMO` | Promote a replica after election / ترقية الاحتياطي بعد الانتخاب |
| `VOTE` | Raft-style election vote / صوت في انتخاب الأغلبية |
| `SYNC` | Ask who was promoted / السؤال عمن ترقى |
| `DUMP` | Full data copy for catch-up / نسخة كاملة للمزامنة |
| `LOG` | Missed operations by LSN / العمليات الفائتة برقم LSN |
| `SETTOTP` | Same TOTP secret on all nodes / نفس سر TOTP في كل العقد |

> **EN:** Servers use these between themselves, signed with the cluster secret. Clients must never send them.
>
> **AR:** تستعملها الخوادم فيما بينها موقعة بسر المجموعة، ويجب ألا يرسلها العملاء أبدا.
