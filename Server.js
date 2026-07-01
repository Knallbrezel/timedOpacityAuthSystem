const express = require("express");
const bcrypt = require("bcrypt");
const path = require("path");
const crypto = require("crypto");
const nodemailer = require("nodemailer");
const session = require("express-session");
const { Pool } = require("pg");

const app = express();

const pool = new Pool({
  user: "postgres",
  host: "localhost",
  database: "database name here",
  password: "db password here",
  port: 5432
});

//Logic for measuring the program step times

const loginTimingStore = {
  count: 0,
  samples: []
};

const resetPasswordTimingStore = {
  count: 0,
  samples: []
};

function percentile(sorted, p) {
  const index = (sorted.length - 1) * p;
  const lower = Math.floor(index);
  const upper = Math.ceil(index);

  if (lower === upper) return sorted[lower];

  return (
    sorted[lower] +
    (sorted[upper] - sorted[lower]) * (index - lower)
  );
}

function calculateStats(values) {
  const sorted = [...values].sort((a, b) => a - b);

  const min = sorted[0];
  const max = sorted[sorted.length - 1];

  const mean =
    sorted.reduce((sum, v) => sum + v, 0) / sorted.length;

  const median = percentile(sorted, 0.5);
  const p90 = percentile(sorted, 0.9);
  const p95 = percentile(sorted, 0.95);
  const p99 = percentile(sorted, 0.99);

  const variance =
    sorted.reduce((sum, v) => sum + (v - mean) ** 2, 0) /
    sorted.length;

  const stddev = Math.sqrt(variance);

  const q1 = percentile(sorted, 0.25);
  const q3 = percentile(sorted, 0.75);
  const iqr = q3 - q1;

  const lowerFence = q1 - 1.5 * iqr;
  const upperFence = q3 + 1.5 * iqr;

  const filtered = sorted.filter(
    (v) => v >= lowerFence && v <= upperFence
  );

  const normalMin = filtered[0];
  const normalMax = filtered[filtered.length - 1];

  return {
    min,
    max,
    mean,
    median,
    p90,
    p95,
    p99,
    stddev,

    normalMin,
    normalMax,
    outlierCount: sorted.length - filtered.length
  };
}

function printTimingStatistics(samples) {
  const labels = Object.keys(samples[0]);

  console.log("\n========== LOGIN TIMING STATS ==========");

  for (const label of labels) {
    const values = samples.map((s) => s[label]);

    const stats = calculateStats(values);

    console.log(`\n${label}`);

    console.table({
      min_ms: stats.min.toFixed(3),
      max_ms: stats.max.toFixed(3),

      normal_min_ms: stats.normalMin.toFixed(3),
      normal_max_ms: stats.normalMax.toFixed(3),

      mean_ms: stats.mean.toFixed(3),
      median_ms: stats.median.toFixed(3),

      p90_ms: stats.p90.toFixed(3),
      p95_ms: stats.p95.toFixed(3),
      p99_ms: stats.p99.toFixed(3),

      stddev_ms: stats.stddev.toFixed(3),

      outliers_removed: stats.outlierCount
    });
  }

  console.log("========================================\n");
}

function nowMs(start) {
  return Number(process.hrtime.bigint() - start) / 1e6;
}

function createRequestMetrics() {
  return {
    __last: 0
  };
}

function mark(metrics, label, start) {
  const current = nowMs(start);

  metrics[label] = current - metrics.__last;

  metrics.__last = current;
}

function saveMetrics(metrics) {
  loginTimingStore.samples.push(metrics);
  loginTimingStore.count++;

  if (loginTimingStore.count >= 10000) {
    printTimingStatistics(loginTimingStore.samples);

    loginTimingStore.count = 0;
    loginTimingStore.samples = [];
  }
}

//MAIN SERVER LOGIC

//initalize database if necessary
async function initDatabase() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id SERIAL PRIMARY KEY,
      username TEXT UNIQUE NOT NULL,
      email TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      salt TEXT NOT NULL,

      verified BOOLEAN DEFAULT false,
      verification_token TEXT,

      reset_token TEXT,
      reset_token_expiry BIGINT
    );
  `);

  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_users_email
    ON users(email);
  `);

  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_users_username
    ON users(username);
  `);

  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_users_verification_token
    ON users(verification_token);
  `);

  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_users_reset_token
    ON users(reset_token);
  `);

  console.log("Database initialized");
}

//logic for sending email to user via gmail api
const transporter = nodemailer.createTransport({
  pool: true,
  maxConnections: 1,
  host: "smtp.gmail.com",
  port: 465,
  secure: true,
  auth: {
    user: "mailaddress here",
    pass: "api PW here"
  }
});

//logic for session generation
app.use(session({
  secret: "eughcweomghxowuirgnncg",
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    secure: false
  }
}));

app.use(express.json());
app.use(express.static("public"));

//function to redirect users to login page if they dont have an active session
function requireLogin(req, res, next) {
  if (req.session.user) {
    next();
  } else {
    res.redirect("/login.html");
  }
}

//register logic
app.post("/register", async (req, res) => {
  const { username, password, email } = req.body;

  const genericResponse = {
    success: true,
    message: "If the account can be created, you will receive an email shortly."
  };

  //break if any register input field is empty
  if (!username || !password || !email) {
    return res.json(genericResponse);
  }


  try {
    //check if user exists
    const existingUser = await pool.query(
      `
      SELECT id
      FROM users
      WHERE username = $1 OR email = $2
      `,
      [username, email]
    );

    //hash entered password
    const saltRounds = 12;
    const salt = await bcrypt.genSalt(saltRounds);
    await bcrypt.hash(password, salt);

    //if user already exists, break
    if (existingUser.rows.length > 0) {
      return res.json(genericResponse);
    }

    const password_hash = await bcrypt.hash(password, salt);

    //generate verification token
    const verificationToken =
      crypto.randomBytes(32).toString("hex");

    //write new user to database
    await pool.query(
      `
      INSERT INTO users (
        username,
        email,
        password_hash,
        salt,
        verified,
        verification_token
      )
      VALUES ($1, $2, $3, $4, $5, $6)
      `,
      [
        username,
        email,
        password_hash,
        salt,
        false,
        verificationToken
      ]
    );

    //generate verification link
    const verificationLink =
      `http://localhost:3000/verify?token=${verificationToken}`;


    //send verification link to email address
    try {
      await transporter.sendMail({
        from: "YOUR_EMAIL@gmail.com",
        to: email,
        subject: "Verify Your Account",
        html: `
          <h2>Verify Your Account</h2>
          <a href="${verificationLink}">
            ${verificationLink}
          </a>
        `
      });
    } catch (err) {
      console.error("Mail error:", err);
    }

    return res.json(genericResponse);

  } catch (err) {
    console.error(err);
    return res.status(500).json({
      error: "Internal server error"
    });
  }
});

//login logic
app.post("/login", async (req, res) => {
  const { username, password } = req.body;

  //db query
  try {
    const result = await pool.query(
      `
      SELECT *
      FROM users
      WHERE username = $1
      `,
      [username]
    );

    const user = result.rows[0];

    //break if user does not exist
    if (!user) {
      return res.status(401).json({
        error: "Invalid username or password"
      });
    }

    const dummySalt =
      "$2b$10$123456789012345678901u";

    const salt = user ? user.salt : dummySalt;


    const expectedHash =
      user ? user.password_hash : null;

    //break if user not verified
    if (!user.verified) {
      return res.status(401).json({
        error: "Invalid username or password"
      });
    }

    //compare entered passwords hash with stored password hash
    const loginValid = await bcrypt.compare(
      password,
      user.password_hash
    );

    //break if invalid password
    if (!loginValid) {
      return res.status(401).json({
        error: "Invalid username or password"
      });
    }

    //create browser session
    req.session.user = {
      username: user.username
    };

    res.json({ success: true });

  } catch (err) {
    console.error(err);

    res.status(500).json({
      error: "Internal server error"
    });
  }
});

//password reset route
app.post("/reset-password", async (req, res) => {
  const start = process.hrtime.bigint();
  const metrics = createRequestMetrics();

  const { email } = req.body;

  const genericResponse = {
    success: true,
    message: "If the email exists, a reset link will be sent."
  };



  //break if email field is empty
  if (!email) {
    return res.json(genericResponse);
  }

  //db request
  try {
    const result = await pool.query(
      `
      SELECT *
      FROM users
      WHERE email = $1
      `,
      [email]
    );

    const user = result.rows[0];

    //generate random 32 byte reset token
    const resetToken =
      crypto.randomBytes(32).toString("hex");


    //execute only if the user exists
    if (user) {

      const expiry =
        Date.now() + 1000 * 60 * 30;


      //update database with reset token
      await pool.query(
        `
        UPDATE users
        SET
          reset_token = $1,
          reset_token_expiry = $2
        WHERE id = $3
        `,
        [resetToken, expiry, user.id]
      );


      const resetLink =
        `http://localhost:3000/newpassword.html?token=${resetToken}`;


      //send email
      try {
        await transporter.sendMail({
          from: "YOUR_EMAIL@gmail.com",
          to: email,
          subject: "Reset your password",
          html: `
            <h2>Password Reset</h2>
            <a href="${resetLink}">
              ${resetLink}
            </a>
          `
        });

      } catch (err) {
        console.error("Mail error:", err);
      }
    }

    return res.json(genericResponse);

  } catch (err) {
    console.error(err);

    res.status(500).json({
      error: "Internal server error"
    });
  }
});

//verify email route
app.get("/verify", async (req, res) => {
  const { token } = req.query;

  try {
    //db query
    const result = await pool.query(
      `
      SELECT *
      FROM users
      WHERE verification_token = $1
      `,
      [token]
    );

    const user = result.rows[0];

    //break if user does not exist
    if (!user) {
      return res
        .status(400)
        .send("Invalid or expired token.");
    }

    //update user status to verified, delete verification token
    await pool.query(
      `
      UPDATE users
      SET
        verified = true,
        verification_token = NULL
      WHERE id = $1
      `,
      [user.id]
    );

    res.send(
      "Email verified successfully! You can now login."
    );

  } catch (err) {
    console.error(err);

    res.status(500).send("Internal server error");
  }
});

//new password route
app.post("/set-new-password", async (req, res) => {
  const { token, password } = req.body;

  if (!token || !password) {
    return res.status(400).json({
      error: "Invalid request"
    });
  }

  try {
    //db query
    const result = await pool.query(
      `
      SELECT *
      FROM users
      WHERE reset_token = $1
      `,
      [token]
    );

    const user = result.rows[0];

    //break if token not in data base
    if (
      !user ||
      user.reset_token_expiry < Date.now()
    ) {
      return res.status(400).json({
        error: "Invalid or expired token"
      });
    }

    const salt = await bcrypt.genSalt(12);

    //hash password
    const password_hash =
      await bcrypt.hash(password, salt);

    //save new password hash to database
    await pool.query(
      `
      UPDATE users
      SET
        password_hash = $1,
        salt = $2,
        reset_token = NULL,
        reset_token_expiry = NULL
      WHERE id = $3
      `,
      [
        password_hash,
        salt,
        user.id
      ]
    );

    res.json({ success: true });

  } catch (err) {
    console.error(err);

    res.status(500).json({
      error: "Internal server error"
    });
  }
});

//content page - this just displays the database
app.get("/users", async (req, res) => {
  try {
    const result = await pool.query(
      "SELECT * FROM users"
    );

    res.json(result.rows);

  } catch (err) {
    console.error(err);

    res.status(500).json({
      error: "Internal server error"
    });
  }
});

//logic for handling private pages
app.get("/user", requireLogin, (req, res) => {
  res.sendFile(
    path.join(__dirname, "private", "user.html")
  );
});

//start Server function
async function startServer() {
  await initDatabase();

  app.listen(3000, () => {
    console.log(
      "Server running at http://localhost:3000"
    );
  });
}

startServer();