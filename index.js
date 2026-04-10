const express = require ('express');
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
const pool = require("./database/db");


const app = express ()
app.use(express.json());

const SECRET_KEY = "663686";

const PORT = 3000

app.listen(PORT, ()=>{
    console.log("Servidor encendido " + PORT)
})

const logger = (req, res, next) => {
  console.log(`
📢 Nueva consulta:
Método: ${req.method}
Ruta: ${req.url}
Fecha: ${new Date().toLocaleString()}
  `);
  next();
};

app.use(logger);


const validarCredenciales = (req, res, next) => {
  const { email, password } = req.body;

  if (!email || !password) {
    return res.status(400).json({
      error: "Email y password son obligatorios",
    });
  }

  next();
};

const validarToken = (req, res, next) => {
  try {
    const authHeader = req.headers.authorization;

    if (!authHeader) {
      return res.status(401).json({
        error: "Token no proporcionado",
      });
    }

    const token = authHeader.split(" ")[1];

    const decoded = jwt.verify(token, SECRET_KEY);

    req.email = decoded.email;

    next();
  } catch (error) {
    return res.status(401).json({
      error: "Token inválido o expirado",
    });
  }
};

app.post('/usuarios', validarCredenciales, async (req, res) =>{
    try {
        const { email, password, rol, lenguage } = req.body;

        const hashedPassword = await bcrypt.hash(password, 10);

    const query = `
      INSERT INTO usuarios (email, password, rol, lenguage)
      VALUES ($1, $2, $3, $4)
      RETURNING *;
    `;

    const values = [email, hashedPassword, rol, lenguage];

    const { rows } = await pool.query(query, values);

    res.status(201).json(rows[0]);

  } catch (error) {
    res.status(500).json({ error: "Error al registrar usuario" });
  }
});

app.post("/login", validarCredenciales, async (req, res) => {
  try {
    const { email, password } = req.body;

    const query = "SELECT * FROM usuarios WHERE email = $1";
    const { rows } = await pool.query(query, [email]);

    if (rows.length === 0) {
      return res.status(404).json({ error: "Usuario no existe" });
    }

    const usuario = rows[0];

    const validPassword = await bcrypt.compare(password, usuario.password);

    if (!validPassword) {
      return res.status(401).json({ error: "Contraseña incorrecta" });
    }

    const token = jwt.sign(
      { email: usuario.email },
      SECRET_KEY,
      { expiresIn: "1h" }
    );

    res.json({ token });

  } catch (error) {
    res.status(500).json({ error: "Error en login" });
  }
});

app.get("/usuarios", validarToken, async (req, res) => {
  try {
    const authHeader = req.headers.authorization;

    if (!authHeader) {
      return res.status(401).json({ error: "Token no proporcionado" });
    }

    const token = authHeader.split(" ")[1];

    const decoded = jwt.verify(token, SECRET_KEY);

    const { email } = decoded;

    const { rows } = await pool.query(
      "SELECT email, rol, lenguage FROM usuarios WHERE email = $1",
      [email]
    );

    if (rows.length === 0) {
      return res.status(404).json({ error: "Usuario no encontrado" });
    }

    return res.json(rows[0]);

  } catch (error) {
    console.log(error);
    return res.status(401).json({ error: "Token inválido o expirado" });
  }
});