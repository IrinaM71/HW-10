import express from "express";
import bcrypt from "bcrypt";
import jwt from "jsonwebtoken";

const app = express();
app.use(express.json());

//Конфигурация JWT
const JWT_SECRET = "your_jwt_secret_key";
const JWT_EXPIRES_IN = "1h";
const PORT = 3000;

// Хранилище пользователей (вместо базы данных)
const users = [
  {
    id: 1,
    username: "admin",
    email: "admin@example.com",
    password: await bcrypt.hash("password1", 10),
    role: "admin",
  },
  {
    id: 2,
    username: "user",
    email: "user@example.com",
    password: await bcrypt.hash("password2", 10),
    role: "user",
  },
];

const issueToken = (payload, expiresIn = JWT_EXPIRES_IN) =>
  jwt.sign(payload, JWT_SECRET, { expiresIn });

const getBearerToken = (req) => {
  const h = req.headers["authorization"];
  if (!h) return null;
  const [type, token] = h.split(" ");
  if (type !== "Bearer") return null;
  return token;
};

const isValidEmail = (email) => {
  const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
  return emailRegex.test(email);
};

const authenticateJWT = (req, res, next) => {
  const token = getBearerToken(req);
  if (!token)
    return res.status(401).json({ message: "Authentication token missing" });

  jwt.verify(token, JWT_SECRET, (err, decoded) => {
    if (err)
      return res.status(401).json({ message: "Invalid or expired token" });
    req.user = decoded;
    next();
  });
};

const authorizeRoles =
  (...roles) =>
  (req, res, next) => {
    if (!roles.includes(req.user.role))
      return res
        .status(403)
        .json({ message: "Access forbidden: insufficient rights" });
    next();
  };

// Маршрут для входа
app.post("/login", async (req, res) => {
  const { username, password } = req.body;
  const user = users.find((u) => u.username === username);
  if (!user || !(await bcrypt.compare(password, user.password)))
    return res.status(401).json({ message: "Invalid username or password" });

  const ok = await bcrypt.compare(password, user.password);
  if (!ok) {
    return res.status(401).json({ message: "Invalid username or password" });
  }

  const token = issueToken({ id: user.id, role: user.role });
  res.json({
    token,
    user: {
      id: user.id,
      username: user.username,
      email: user.email,
      role: user.role,
    },
  });
});

//Обновление email
app.put("/update-email", authenticateJWT, async (req, res) => {
  const { Email } = req.body;
  if (!isValidEmail(Email))
    return res.status(400).json({ message: "Invalid email format" });

  const user = users.find((u) => u.id === req.user.id);
  if (!user) return res.status(404).json({ message: "User not found" });

  user.email = Email;
  res.json({ message: "Email updated successfully", email: user.email });
});

// Удаление акаунта
app.delete("/delete-account", authenticateJWT, (req, res) => {
  const userIndex = users.findIndex((u) => u.id === req.user.id);
  if (userIndex === -1)
    return res.status(404).json({ message: "User not found" });

  const deleted = users[userIndex];
  users.splice(userIndex, 1);
  res.json({
    message: "Account deleted successfully",
    user: { id: deleted.id, username: deleted.username },
  });
});

//Обновление роли (только для админа)
app.put(
  "/update-role",
  authenticateJWT,
  authorizeRoles("admin"),
  (req, res) => {
    const { userId, newRole } = req.body;
    const user = users.find((u) => u.id === userId);
    if (!user) return res.status(404).json({ message: "User not found" });
    user.role = newRole;
    res.json({
      message: "Role updated successfully",
      user: {
        id: user.id,
        username: user.username,
        email: user.email,
        role: user.role,
      },
    });
  }
);

//Обновление токена
app.post("/refresh-token", authenticateJWT, (req, res) => {
  const newtoken = issueToken({
    id: req.user.id,
    username: req.user.username,
    role: req.user.role,
  });
  res.json({ token });
});

app.listen(PORT, () => {
  console.log(`Server running on http://localhost:${PORT}`);
});
