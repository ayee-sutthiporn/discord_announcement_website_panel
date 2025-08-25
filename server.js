import "dotenv/config";
import express from "express";
import session from "express-session";
import passport from "passport";
import { Strategy as DiscordStrategy } from "passport-discord";
import expressLayouts from "express-ejs-layouts";
import helmet from "helmet";
import path from "path";
import { fileURLToPath } from "url";
import cookieParser from "cookie-parser";
import csrf from "csurf";
import rateLimit from "express-rate-limit";
import { Client, GatewayIntentBits, ChannelType, Events } from "discord.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

// ----- ENV -----
const {
  DISCORD_TOKEN,
  GUILD_ID,
  DISCORD_CLIENT_ID,
  DISCORD_CLIENT_SECRET,
  DISCORD_CALLBACK_URL,
  SESSION_SECRET,
  ALLOWED_USER_IDS = "",
  PORT = 3000,
} = process.env;

if (
  !DISCORD_TOKEN ||
  !GUILD_ID ||
  !DISCORD_CLIENT_ID ||
  !DISCORD_CLIENT_SECRET ||
  !SESSION_SECRET
) {
  console.error(
    "กรุณาตั้งค่า .env ให้ครบ: DISCORD_TOKEN, GUILD_ID, DISCORD_CLIENT_ID, DISCORD_CLIENT_SECRET, SESSION_SECRET"
  );
  process.exit(1);
}

const ALLOWED_SET = new Set(
  ALLOWED_USER_IDS.split(",")
    .map((s) => s.trim())
    .filter(Boolean)
);

// ----- Discord Bot -----
const bot = new Client({ intents: [GatewayIntentBits.Guilds] });

bot.once(Events.ClientReady, (c) => {
  console.log(`✅ Bot online as ${c.user.tag}`);
});

bot.login(DISCORD_TOKEN);

// ----- Express App -----
const app = express();
app.set("view engine", "ejs");
app.set("views", path.join(__dirname, "views"));
app.use(expressLayouts);
app.set("layout", "layout"); // ใช้ views/layout.ejs เป็น layout หลัก
app.use("/public", express.static(path.join(__dirname, "public")));

app.use(helmet({ contentSecurityPolicy: false })); // Dev: ปิด CSP ชั่วคราว
app.use(express.urlencoded({ extended: true }));
app.use(cookieParser());
app.use(
  session({
    secret: SESSION_SECRET,
    resave: false,
    saveUninitialized: false,
  })
);

// CSRF (cookie-based)
const csrfProtection = csrf({ cookie: true });

// จำกัดการยิง POST /send
const sendLimiter = rateLimit({
  windowMs: 15 * 1000,
  max: 5,
});

// ----- Passport (Discord OAuth2) -----
passport.serializeUser((user, done) => done(null, user));
passport.deserializeUser((obj, done) => done(null, obj));

passport.use(
  new DiscordStrategy(
    {
      clientID: DISCORD_CLIENT_ID,
      clientSecret: DISCORD_CLIENT_SECRET,
      callbackURL: DISCORD_CALLBACK_URL,
      scope: ["identify", "guilds"],
    },
    (accessToken, refreshToken, profile, done) => {
      return done(null, profile);
    }
  )
);

app.use(passport.initialize());
app.use(passport.session());

// ----- Middlewares -----
function ensureAuth(req, res, next) {
  if (req.isAuthenticated?.()) return next();
  res.redirect("/login");
}

async function ensureAllowed(req, res, next) {
  // ถ้าระบุ whitelist → ตรวจ user.id
  if (ALLOWED_SET.size > 0) {
    if (!ALLOWED_SET.has(req.user.id)) {
      return res
        .status(403)
        .render("error", {
          message: "คุณไม่มีสิทธิ์เข้าใช้งาน (ไม่อยู่ใน whitelist)",
        });
    }
  } else {
    // ไม่ระบุ whitelist → ต้องอยู่ในกิลด์ที่กำหนด
    const inGuild = (req.user.guilds || []).some((g) => g.id === GUILD_ID);
    if (!inGuild)
      return res
        .status(403)
        .render("error", { message: "คุณไม่ได้อยู่ในกิลด์ที่กำหนด" });
  }
  next();
}

// ----- Routes -----
app.get("/", ensureAuth, ensureAllowed, csrfProtection, async (req, res) => {
  try {
    const guild = await bot.guilds.fetch(GUILD_ID);
    const channels = (await guild.channels.fetch())
      .filter(
        (ch) =>
          ch &&
          (ch.type === ChannelType.GuildText ||
            ch.type === ChannelType.GuildAnnouncement)
      )
      .map((ch) => ({ id: ch.id, name: ch.name, type: ch.type }));

    res.render("index", {
      title: "Send Message",
      user: req.user,
      channels,
      csrfToken: req.csrfToken(),
      sent: req.query.sent === "1",
    });
  } catch (e) {
    console.error("load channels error:", e);
    res.status(500).render("error", { message: "ไม่สามารถโหลดรายชื่อช่องได้" });
  }
});

app.get("/login", (req, res) => {
  res.render("login", { title: "Login" });
});

app.get("/auth/discord", passport.authenticate("discord"));

app.get(
  "/auth/discord/callback",
  passport.authenticate("discord", { failureRedirect: "/login" }),
  (req, res) => res.redirect("/")
);

app.post("/logout", ensureAuth, (req, res) => {
  req.logout(() => res.redirect("/login"));
});

app.post(
  "/send",
  ensureAuth,
  ensureAllowed,
  sendLimiter,
  csrfProtection,
  async (req, res) => {
    const { channelId, message } = req.body || {};
    try {
      if (!channelId || !message?.trim()) {
        return res
          .status(400)
          .render("error", { message: "กรุณาเลือกห้องและกรอกข้อความ" });
      }
      const channel = await bot.channels.fetch(channelId);
      if (!channel?.isTextBased()) {
        return res
          .status(400)
          .render("error", { message: "Channel นี้ไม่ใช่ข้อความ" });
      }
      await channel.send(message.trim());
      res.redirect("/?sent=1");
    } catch (e) {
      console.error("send error:", e);
      res
        .status(500)
        .render("error", { message: "ส่งไม่สำเร็จ อาจไม่มีสิทธิ์ในห้องนี้" });
    }
  }
);

// ----- Start -----
app.listen(PORT, () => {
  console.log(`🌐 Web running on http://localhost:${PORT}`);
});
