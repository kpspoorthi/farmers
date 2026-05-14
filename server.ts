import express from "express";
import path from "path";
import fs from "fs";
import { createServer as createViteServer } from "vite";
import initSqlJs from "sql.js";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import dotenv from "dotenv";

dotenv.config();

const dbFile = path.join(process.cwd(), "farmers_direct.db");
const SQL = await initSqlJs({
  locateFile: (file: string) => path.join(process.cwd(), "node_modules", "sql.js", "dist", file),
});
const db = new SQL.Database(fs.existsSync(dbFile) ? fs.readFileSync(dbFile) : undefined);
const JWT_SECRET = process.env.JWT_SECRET || "your-secret-key-for-dev";

function persistDb() {
  fs.writeFileSync(dbFile, Buffer.from(db.export()));
}

function getLastInsertRowId() {
  const result = db.exec("SELECT last_insert_rowid() AS id");
  return result[0]?.values[0][0] as number;
}

// Initialize Database
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    email TEXT UNIQUE NOT NULL,
    password TEXT NOT NULL,
    phone TEXT,
    role TEXT CHECK(role IN ('farmer', 'buyer')) NOT NULL,
    location TEXT,
    createdAt DATETIME DEFAULT CURRENT_TIMESTAMP
  );

  CREATE TABLE IF NOT EXISTS crops (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    farmerId INTEGER NOT NULL,
    name TEXT NOT NULL,
    quantity REAL NOT NULL,
    price REAL NOT NULL,
    status TEXT DEFAULT 'Planted',
    location TEXT,
    createdAt DATETIME DEFAULT CURRENT_TIMESTAMP,
    updatedAt DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (farmerId) REFERENCES users(id)
  );

  CREATE TABLE IF NOT EXISTS orders (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    cropId INTEGER NOT NULL,
    buyerId INTEGER NOT NULL,
    farmerId INTEGER NOT NULL,
    quantity REAL NOT NULL,
    totalPrice REAL NOT NULL,
    status TEXT DEFAULT 'Pending',
    createdAt DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (cropId) REFERENCES crops(id),
    FOREIGN KEY (buyerId) REFERENCES users(id),
    FOREIGN KEY (farmerId) REFERENCES users(id)
  );

  CREATE TABLE IF NOT EXISTS reviews (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    cropId INTEGER NOT NULL,
    userId INTEGER NOT NULL,
    rating INTEGER CHECK(rating BETWEEN 1 AND 5),
    comment TEXT,
    createdAt DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (cropId) REFERENCES crops(id),
    FOREIGN KEY (userId) REFERENCES users(id)
  );
`);

async function startServer() {
  const app = express();
  app.use(express.json());

  app.get("/api/health", (req, res) => {
    res.json({ status: "ok", time: new Date().toISOString() });
  });

  // Auth Middlware
  const authenticateToken = (req: any, res: any, next: any) => {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];
    if (!token) return res.sendStatus(401);

    jwt.verify(token, JWT_SECRET, (err: any, user: any) => {
      if (err) return res.sendStatus(403);
      req.user = user;
      next();
    });
  };

  // Auth Routes
  app.post("/api/auth/register", (req, res) => {
    const { name, phone, role, location } = req.body;
    const email = req.body.email?.trim().toLowerCase();
    const password = req.body.password;

    console.log(`Registration attempt for: ${email} as ${role}`);
    try {
      if (!email || !password) {
        return res.status(400).json({ error: "Email and password are required" });
      }
      const hashedPassword = bcrypt.hashSync(password, 10);
      const stmt = db.prepare("INSERT INTO users (name, email, password, phone, role, location) VALUES (?, ?, ?, ?, ?, ?)");
      stmt.run([name, email, hashedPassword, phone, role, location]);
      stmt.free();
      persistDb();
      console.log(`Registration successful for: ${email}`);
      res.status(201).json({ id: getLastInsertRowId() });
    } catch (error: any) {
      console.error("Registration error:", error.message);
      if (error.message.includes("UNIQUE")) {
        res.status(400).json({ error: "This email is already registered. Please login instead." });
      } else {
        res.status(500).json({ error: "Registration failed" });
      }
    }
  });

  app.post("/api/auth/login", (req, res) => {
    const email = req.body.email?.trim().toLowerCase();
    const password = req.body.password;

    console.log(`Login attempt for: ${email}`);
    try {
      const stmt = db.prepare("SELECT * FROM users WHERE email = ?");
      const user: any = stmt.getAsObject([email]);
      stmt.free();
      
      if (!user || Object.keys(user).length === 0) {
        console.log(`Login failed: User ${email} not found`);
        return res.status(401).json({ error: "No account found with this email." });
      }

      if (bcrypt.compareSync(password, user.password)) {
        console.log(`Login successful for: ${email}`);
        const token = jwt.sign({ id: user.id, role: user.role, name: user.name }, JWT_SECRET, { expiresIn: '24h' });
        res.json({ token, user: { id: user.id, name: user.name, role: user.role, email: user.email, location: user.location } });
      } else {
        console.log(`Login failed for: ${email} - Password mismatch`);
        res.status(401).json({ error: "Incorrect password. Please try again." });
      }
    } catch (error: any) {
      console.error("Login error:", error.message);
      res.status(500).json({ error: "Internal server error" });
    }
  });

  // Farmer Routes
  app.get("/api/farmer/crops", authenticateToken, (req: any, res) => {
    if (req.user.role !== 'farmer') return res.sendStatus(403);
    const stmt = db.prepare("SELECT * FROM crops WHERE farmerId = ?");
    const crops = stmt.allAsObjects([req.user.id]);
    stmt.free();
    res.json(crops);
  });

  app.post("/api/farmer/crops", authenticateToken, (req: any, res) => {
    if (req.user.role !== 'farmer') return res.sendStatus(403);
    const { name, quantity, price, status, location } = req.body;
    const stmt = db.prepare("INSERT INTO crops (farmerId, name, quantity, price, status, location) VALUES (?, ?, ?, ?, ?, ?)");
    stmt.run([req.user.id, name, quantity, price, status, location || req.user.location]);
    stmt.free();
    persistDb();
    res.status(201).json({ id: getLastInsertRowId() });
  });

  app.patch("/api/farmer/crops/:id", authenticateToken, (req: any, res) => {
    if (req.user.role !== 'farmer') return res.sendStatus(403);
    const { quantity, price, status } = req.body;
    const stmt = db.prepare("UPDATE crops SET quantity = ?, price = ?, status = ?, updatedAt = CURRENT_TIMESTAMP WHERE id = ? AND farmerId = ?");
    stmt.run([quantity, price, status, req.params.id, req.user.id]);
    stmt.free();
    persistDb();
    res.json({ success: true });
  });

  app.delete("/api/farmer/crops/:id", authenticateToken, (req: any, res) => {
    if (req.user.role !== 'farmer') return res.sendStatus(403);
    const stmt = db.prepare("DELETE FROM crops WHERE id = ? AND farmerId = ?");
    stmt.run([req.params.id, req.user.id]);
    stmt.free();
    persistDb();
    res.json({ success: true });
  });

  // Insights / Suggestions Route
  app.get("/api/insights/crop-distribution", authenticateToken, (req, res) => {
    const stmt = db.prepare(`
      SELECT name, SUM(quantity) as totalQuantity, COUNT(*) as farmerCount 
      FROM crops 
      GROUP BY name 
      ORDER BY totalQuantity DESC
    `);
    const stats = stmt.allAsObjects();
    stmt.free();
    res.json(stats);
  });

  // Buyer Routes
  app.get("/api/buyer/marketplace", authenticateToken, (req, res) => {
    const stmt = db.prepare(`
      SELECT c.*, u.name as farmerName, u.location as farmerLocation
      FROM crops c
      JOIN users u ON c.farmerId = u.id
      WHERE c.quantity > 0
    `);
    const crops = stmt.allAsObjects();
    stmt.free();
    res.json(crops);
  });

  app.post("/api/buyer/orders", authenticateToken, (req: any, res) => {
    if (req.user.role !== 'buyer') return res.sendStatus(403);
    const { cropId, quantity } = req.body;

    try {
      db.exec("BEGIN");
      const cropStmt = db.prepare("SELECT * FROM crops WHERE id = ?");
      const crop: any = cropStmt.getAsObject([cropId]);
      cropStmt.free();

      if (!crop || crop.quantity < quantity) {
        db.exec("ROLLBACK");
        throw new Error("Insufficient stock");
      }

      const totalPrice = crop.price * quantity;
      const insertStmt = db.prepare("INSERT INTO orders (cropId, buyerId, farmerId, quantity, totalPrice, status) VALUES (?, ?, ?, ?, ?, 'Pending')");
      insertStmt.run([cropId, req.user.id, crop.farmerId, quantity, totalPrice]);
      insertStmt.free();

      const updateStmt = db.prepare("UPDATE crops SET quantity = quantity - ? WHERE id = ?");
      updateStmt.run([quantity, cropId]);
      updateStmt.free();

      db.exec("COMMIT");
      persistDb();
      res.status(201).json({ success: true });
    } catch (error: any) {
      console.error("Order creation error:", error.message);
      res.status(400).json({ error: error.message });
    }
  });

  // Order Management
  app.get("/api/orders", authenticateToken, (req: any, res) => {
    let orders;
    if (req.user.role === 'farmer') {
      const stmt = db.prepare(`
        SELECT o.*, c.name as cropName, u.name as buyerName
        FROM orders o
        JOIN crops c ON o.cropId = c.id
        JOIN users u ON o.buyerId = u.id
        WHERE o.farmerId = ?
      `);
      orders = stmt.allAsObjects([req.user.id]);
      stmt.free();
    } else {
      const stmt = db.prepare(`
        SELECT o.*, c.name as cropName, u.name as farmerName
        FROM orders o
        JOIN crops c ON o.cropId = c.id
        JOIN users u ON o.farmerId = u.id
        WHERE o.buyerId = ?
      `);
      orders = stmt.allAsObjects([req.user.id]);
      stmt.free();
    }
    res.json(orders);
  });

  app.patch("/api/orders/:id", authenticateToken, (req: any, res) => {
    const { status } = req.body;
    const stmt = db.prepare("UPDATE orders SET status = ? WHERE id = ? AND (farmerId = ? OR buyerId = ?)");
    stmt.run([status, req.params.id, req.user.id, req.user.id]);
    stmt.free();
    persistDb();
    res.json({ success: true });
  });

  // Vite middleware for development
  if (process.env.NODE_ENV !== "production") {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: "spa",
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.join(process.cwd(), 'dist');
    app.use(express.static(distPath));
    app.get('*', (req, res) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  const PORT = 3000;
  app.listen(PORT, "0.0.0.0", () => {
    console.log(`Server running on http://localhost:${PORT}`);
  });
}

startServer().catch(console.error);
