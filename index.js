// server.js
const express = require("express");
const cors = require("cors");
const jwt = require("jsonwebtoken");
const bcrypt = require("bcrypt");
const fs = require("fs");
const path = require("path");
const multer = require("multer");
// const mysql = require("mysql2/promise");
require("dotenv").config();

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || "super_secret_key_123";

// ================= MIDDLEWARE =================
app.use(cors());
app.use(express.json());

// ================= MYSQL CONNECTION =================
// const pool = mysql.createPool({
//     host: process.env.DB_HOST || "localhost",
//     user: process.env.DB_USER || "root",
//     password: process.env.DB_PASSWORD || "",
//     database: process.env.DB_NAME || "blog_jobs_db",
//     waitForConnections: true,
//     connectionLimit: 10,
//     queueLimit: 0
// });
const mysql = require("mysql2/promise");
const pool = mysql.createPool({
    host: process.env.DB_HOST,
    port: process.env.DB_PORT,
    user: process.env.DB_USER,
    password: process.env.DB_PASSWORD,
    database: process.env.DB_NAME, // or "railway" if not created
    ssl: {
        rejectUnauthorized: false
    },
    waitForConnections: true,
    connectionLimit: 10,
    queueLimit: 0
});


// ================= FILE UPLOAD =================
const UPLOADS_DIR = path.join(__dirname, "uploads");

if (!fs.existsSync(UPLOADS_DIR)) fs.mkdirSync(UPLOADS_DIR, { recursive: true });

const storage = multer.diskStorage({
    destination: (req, file, cb) => cb(null, UPLOADS_DIR),
    filename: (req, file, cb) => {
        const uniqueSuffix = Date.now() + "-" + Math.round(Math.random() * 1e9);
        const ext = path.extname(file.originalname);
        cb(null, file.fieldname + "-" + uniqueSuffix + ext);
    }
});

const fileFilter = (req, file, cb) => {
    const allowedTypes = /jpeg|jpg|png|gif|webp/;
    const extname = allowedTypes.test(path.extname(file.originalname).toLowerCase());
    const mimetype = allowedTypes.test(file.mimetype);
    if (extname && mimetype) cb(null, true);
    else cb(new Error("Only image files are allowed!"), false);
};

const upload = multer({ storage, fileFilter, limits: { fileSize: 5 * 1024 * 1024 } });
app.use("/uploads", express.static(UPLOADS_DIR));

// ================= AUTH MIDDLEWARE =================
const authenticateToken = (req, res, next) => {
    const authHeader = req.headers.authorization;
    if (!authHeader) return res.status(401).json({ success: false, message: "No token" });

    const token = authHeader.split(" ")[1];
    jwt.verify(token, JWT_SECRET, (err, user) => {
        if (err) return res.status(403).json({ success: false, message: "Invalid token" });
        req.user = user;
        next();
    });
};

// ================= ROOT =================
app.get("/", (req, res) => {
    res.json({ message: "Blog & Jobs API running" });
});

// ================= USERS =================
app.get("/api/users", async (req, res) => {
    try {
        const [users] = await pool.query("SELECT id, firstName, lastName, email, avatar, registeredAt FROM users");
        res.json({ success: true, data: users });
    } catch (err) {
        console.error(err);
        res.status(500).json({ success: false, message: "Server error" });
    }
});

app.get("/api/users/:id", async (req, res) => {
    try {
        const [rows] = await pool.query("SELECT id, firstName, lastName, email, avatar, registeredAt FROM users WHERE id = ?", [req.params.id]);
        if (!rows.length) return res.status(404).json({ success: false, message: "User not found" });
        res.json({ success: true, data: rows[0] });
    } catch (err) {
        console.error(err);
        res.status(500).json({ success: false, message: "Server error" });
    }
});

// ================= AUTH =================
app.post("/api/auth/register", async (req, res) => {
    try {
        const { firstName, lastName, email, password } = req.body;
        if (!email || !password) return res.status(400).json({ result: false, message: "Email & password required" });
        if (password.length < 6) return res.status(400).json({ result: false, message: "Password min 6 characters" });

        const [existing] = await pool.query("SELECT id FROM users WHERE email = ?", [email]);
        if (existing.length) return res.status(400).json({ result: false, message: "Email exists" });

        const hashedPassword = await bcrypt.hash(password, 10);
        const [result] = await pool.query(
            "INSERT INTO users (firstName, lastName, email, password, avatar, registeredAt) VALUES (?, ?, ?, ?, ?, ?)",
            [firstName || "", lastName || "", email, hashedPassword,
                "https://i.pinimg.com/236x/d6/5c/fa/d65cfa8b47227df12fb97217e8f940e3.jpg",
            new Date()]
        );

        const token = jwt.sign({ sub: result.insertId }, JWT_SECRET, { expiresIn: "7d" });

        res.status(201).json({
            result: true,
            message: "Register successful",
            data: { user: { id: result.insertId, firstName, lastName, email, avatar: "https://i.pinimg.com/236x/d6/5c/fa/d65cfa8b47227df12fb97217e8f940e3.jpg" }, token }
        });
    } catch (err) {
        console.error(err);
        res.status(500).json({ result: false, message: "Server error" });
    }
});

app.post("/api/auth/login", async (req, res) => {
    try {
        const { email, password } = req.body;
        const [rows] = await pool.query("SELECT * FROM users WHERE email = ?", [email]);
        const user = rows[0];
        if (!user) return res.status(401).json({ result: false, message: "Invalid credentials" });

        const match = await bcrypt.compare(password, user.password);
        if (!match) return res.status(401).json({ result: false, message: "Invalid credentials" });

        const token = jwt.sign({ sub: user.id }, JWT_SECRET, { expiresIn: "7d" });
        res.json({ result: true, message: "Login successful", data: { user: { id: user.id, firstName: user.firstName, lastName: user.lastName, email: user.email, avatar: user.avatar }, token } });
    } catch (err) {
        console.error(err);
        res.status(500).json({ result: false, message: "Server error" });
    }
});

// ================= CATEGORIES =================
app.get("/api/categories", async (req, res) => {
    try {
        const [categories] = await pool.query("SELECT * FROM categories");
        res.json({ success: true, data: categories });
    } catch (err) {
        console.error(err);
        res.status(500).json({ success: false, message: "Server error" });
    }
});

app.get("/api/categories/:id", async (req, res) => {
    try {
        const [rows] = await pool.query("SELECT * FROM categories WHERE id = ?", [req.params.id]);
        if (!rows.length) return res.status(404).json({ success: false, message: "Category not found" });
        res.json({ success: true, data: rows[0] });
    } catch (err) {
        console.error(err);
        res.status(500).json({ success: false, message: "Server error" });
    }
});

app.post("/api/categories", authenticateToken, async (req, res) => {
    try {
        const { name } = req.body;
        if (!name) return res.status(400).json({ success: false, message: "Category name required" });

        const [result] = await pool.query("INSERT INTO categories (name, createdAt) VALUES (?, ?)", [name, new Date()]);
        res.status(201).json({ success: true, data: { id: result.insertId, name, createdAt: new Date() } });
    } catch (err) {
        console.error(err);
        res.status(500).json({ success: false, message: "Server error" });
    }
});

app.put("/api/categories/:id", authenticateToken, async (req, res) => {
    try {
        const { name } = req.body;
        if (!name) return res.status(400).json({ success: false, message: "Category name required" });

        const [result] = await pool.query("UPDATE categories SET name = ?, updatedAt = ? WHERE id = ?", [name, new Date(), req.params.id]);
        if (result.affectedRows === 0) return res.status(404).json({ success: false, message: "Category not found" });

        res.json({ success: true, data: { id: parseInt(req.params.id), name, updatedAt: new Date() } });
    } catch (err) {
        console.error(err);
        res.status(500).json({ success: false, message: "Server error" });
    }
});

app.delete("/api/categories/:id", authenticateToken, async (req, res) => {
    try {
        const [result] = await pool.query("DELETE FROM categories WHERE id = ?", [req.params.id]);
        if (result.affectedRows === 0) return res.status(404).json({ success: false, message: "Category not found" });
        res.json({ success: true, data: { id: parseInt(req.params.id) } });
    } catch (err) {
        console.error(err);
        res.status(500).json({ success: false, message: "Server error" });
    }
});

// ================= POSTS =================
// Similar to categories, we replace JSON read/write with DB queries
// CREATE / READ / UPDATE / DELETE posts
// We'll use 'upload.single("image")' as in your JSON version
// You can follow same pattern for jobs

// ================= START SERVER =================
app.listen(PORT, () => {
    console.log(`🚀 Server running at http://localhost:${PORT}`);
    console.log(`📁 Uploads directory: ${UPLOADS_DIR}`);
});