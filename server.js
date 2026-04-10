const express = require("express");
const mysql = require("mysql2/promise");
const path = require("path");
const jwt = require("jsonwebtoken");
const bcrypt = require("bcrypt");
const app = express();
const PORT = 3000;
const SECRET_KEY = "cine-secret-key";

app.use(express.json());
app.use(express.static(path.join(__dirname, "static")));

const pool = mysql.createPool({
  host: "localhost",
  user: "testuser",
  password: "1234",
  database: "testdb",
  waitForConnections: true,
  connectionLimit: 10,
  queueLimit: 0,
  dateStrings: true,
});

// --- [1] 페이지 라우팅 ---
app.get("/", (req, res) =>
  res.sendFile(path.join(__dirname, "templates", "main.html")),
);
app.get("/login", (req, res) =>
  res.sendFile(path.join(__dirname, "templates", "login.html")),
);
app.get("/signup", (req, res) =>
  res.sendFile(path.join(__dirname, "templates", "signup.html")),
);
app.get("/write", (req, res) =>
  res.sendFile(path.join(__dirname, "templates", "write.html")),
);
app.get("/category", (req, res) =>
  res.sendFile(path.join(__dirname, "templates", "category.html")),
);
app.get("/mypage", (req, res) =>
  res.sendFile(path.join(__dirname, "templates", "mypage.html")),
);

// --- [2] 유저 관련 API ---

// 회원가입
app.post("/api/register", async (req, res) => {
  const { user_id, password, name, email } = req.body;
  try {
    const hashedPw = await bcrypt.hash(password, 10);
    await pool.query(
      "INSERT INTO users (user_id, password, name, email) VALUES (?, ?, ?, ?)",
      [user_id, hashedPw, name, email],
    );
    res.json({ success: true });
  } catch (err) {
    res
      .status(500)
      .json({ success: false, error: "아이디 중복 또는 서버 에러" });
  }
});

// 로그인
app.post("/api/login", async (req, res) => {
  const { user_id, password } = req.body;
  try {
    const [rows] = await pool.query("SELECT * FROM users WHERE user_id = ?", [
      user_id,
    ]);
    if (rows.length > 0 && (await bcrypt.compare(password, rows[0].password))) {
      const token = jwt.sign(
        { id: rows[0].id, user_id: rows[0].user_id },
        SECRET_KEY,
        { expiresIn: "1h" },
      );
      res.json({ success: true, token });
    } else {
      res
        .status(401)
        .json({ success: false, error: "로그인 정보가 틀립니다." });
    }
  } catch (err) {
    res.status(500).json({ error: "에러" });
  }
});

// 내 정보 가져오기 (마이페이지용)
app.get("/api/user/me", async (req, res) => {
  const authHeader = req.headers.authorization;
  if (!authHeader) return res.status(401).json({ error: "인증 필요" });
  const token = authHeader.split(" ")[1];
  try {
    const decoded = jwt.verify(token, SECRET_KEY);
    const [rows] = await pool.query(
      "SELECT user_id, email, name FROM users WHERE id = ?",
      [decoded.id],
    );
    res.json(rows[0]);
  } catch (err) {
    res.status(403).json({ error: "인증 실패" });
  }
});

// 내 정보 수정하기 (비밀번호 변경 로직 보강)
app.put("/api/user/update", async (req, res) => {
  const authHeader = req.headers.authorization;
  if (!authHeader)
    return res.status(401).json({ error: "로그인이 필요합니다." });
  const token = authHeader.split(" ")[1];

  try {
    const decoded = jwt.verify(token, SECRET_KEY);
    const { password, email } = req.body;

    // 비밀번호가 입력된 경우에만 새로 해싱하여 업데이트
    if (password && password.trim() !== "") {
      const hashedPw = await bcrypt.hash(password, 10);
      await pool.query(
        "UPDATE users SET password = ?, email = ? WHERE id = ?",
        [hashedPw, email, decoded.id],
      );
    } else {
      // 비밀번호 미입력 시 이메일만 업데이트
      await pool.query("UPDATE users SET email = ? WHERE id = ?", [
        email,
        decoded.id,
      ]);
    }
    res.json({ success: true });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "수정 실패" });
  }
});

// --- [3] 게시글 관련 API ---

app.get("/api/posts", async (req, res) => {
  const { category } = req.query;
  let sql =
    "SELECT p.*, u.user_id FROM posts p JOIN users u ON p.user_id = u.id";
  const params = [];
  if (category && category !== "전체") {
    sql += " WHERE p.category = ?";
    params.push(category);
  }
  sql += " ORDER BY p.created_at DESC";
  const [rows] = await pool.query(sql, params);
  res.json(rows);
});

// [수정] 내가 쓴 글만 조회 (보안을 위해 토큰에서 ID 추출)
app.get("/api/posts/my", async (req, res) => {
  const authHeader = req.headers.authorization;
  if (!authHeader)
    return res.status(401).json({ error: "로그인이 필요합니다." });
  const token = authHeader.split(" ")[1];

  try {
    const decoded = jwt.verify(token, SECRET_KEY);
    const [rows] = await pool.query(
      "SELECT p.*, u.user_id FROM posts p JOIN users u ON p.user_id = u.id WHERE p.user_id = ? ORDER BY p.created_at DESC",
      [decoded.id],
    );
    res.json(rows);
  } catch (err) {
    res.status(403).json({ error: "인증 실패" });
  }
});

app.post("/api/posts", async (req, res) => {
  const authHeader = req.headers.authorization;
  if (!authHeader) return res.status(401).json({ error: "로그인 필요" });
  const token = authHeader.split(" ")[1];
  try {
    const decoded = jwt.verify(token, SECRET_KEY);
    const { title, content, category, is_spoiler } = req.body;
    await pool.query(
      "INSERT INTO posts (user_id, title, content, category, is_spoiler) VALUES (?, ?, ?, ?, ?)",
      [decoded.id, title, content, category, is_spoiler ? 1 : 0],
    );
    res.json({ success: true });
  } catch (err) {
    res.status(403).json({ error: "인증 실패" });
  }
});

// 좋아요 토글
app.post("/api/posts/:id/like", async (req, res) => {
  const authHeader = req.headers.authorization;
  if (!authHeader) return res.status(401).json({ error: "로그인 필요" });
  const token = authHeader.split(" ")[1];
  try {
    const decoded = jwt.verify(token, SECRET_KEY);
    const [existing] = await pool.query(
      "SELECT * FROM post_likes WHERE post_id = ? AND user_id = ?",
      [req.params.id, decoded.id],
    );
    if (existing.length > 0) {
      await pool.query("DELETE FROM post_likes WHERE id = ?", [existing[0].id]);
      await pool.query(
        "UPDATE posts SET likes = GREATEST(0, likes - 1) WHERE id = ?",
        [req.params.id],
      );
      res.json({ action: "unliked" });
    } else {
      await pool.query(
        "INSERT INTO post_likes (post_id, user_id) VALUES (?, ?)",
        [req.params.id, decoded.id],
      );
      await pool.query("UPDATE posts SET likes = likes + 1 WHERE id = ?", [
        req.params.id,
      ]);
      res.json({ action: "liked" });
    }
  } catch (err) {
    res.status(500).json({ error: "좋아요 실패" });
  }
});

// 댓글 로직
app.post("/api/comments", async (req, res) => {
  const authHeader = req.headers.authorization;
  if (!authHeader) return res.status(401).json({ error: "로그인 필요" });
  const token = authHeader.split(" ")[1];
  try {
    const decoded = jwt.verify(token, SECRET_KEY);
    await pool.query(
      "INSERT INTO comments (post_id, user_id, content) VALUES (?, ?, ?)",
      [req.body.post_id, decoded.id, req.body.content],
    );
    res.json({ success: true });
  } catch (err) {
    res.status(403).json({ error: "인증 실패" });
  }
});

app.get("/api/posts/:id/comments", async (req, res) => {
  const [rows] = await pool.query(
    "SELECT c.*, u.user_id FROM comments c JOIN users u ON c.user_id = u.id WHERE c.post_id = ? ORDER BY c.created_at ASC",
    [req.params.id],
  );
  res.json(rows);
});

app.listen(PORT, () =>
  console.log(`🎬 Cinephile Server: http://localhost:${PORT}`),
);
