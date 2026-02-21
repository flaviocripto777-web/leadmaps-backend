import express from "express";
import { createServer as createViteServer } from "vite";
import path from "path";
import cors from "cors";
import dotenv from "dotenv";
import { createClient } from "@supabase/supabase-js";
import jwt from "jsonwebtoken";
import bcrypt from "bcryptjs";
import axios from "axios";
import CryptoJS from "crypto-js";

dotenv.config();

const app = express();
const PORT = 3000;

app.use(cors());
app.use(express.json());

// --- Supabase Setup ---
const supabaseUrl = process.env.SUPABASE_URL || "";
const supabaseServiceKey = process.env.SUPABASE_SERVICE_ROLE_KEY || "";
const supabase = createClient(supabaseUrl, supabaseServiceKey);

// --- Encryption Setup ---
const ENCRYPTION_KEY = process.env.ENCRYPTION_KEY || "default_key_change_me";

const encrypt = (text: string) => {
  return CryptoJS.AES.encrypt(text, ENCRYPTION_KEY).toString();
};

const decrypt = (ciphertext: string) => {
  const bytes = CryptoJS.AES.decrypt(ciphertext, ENCRYPTION_KEY);
  return bytes.toString(CryptoJS.enc.Utf8);
};

// --- Middleware ---
const authenticateToken = async (req: any, res: any, next: any) => {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];

  if (!token) return res.status(401).json({ error: "Unauthorized" });

  jwt.verify(token, process.env.JWT_SECRET || "secret", (err: any, user: any) => {
    if (err) return res.status(403).json({ error: "Forbidden" });
    req.user = user;
    next();
  });
};

const validateSubscription = async (req: any, res: any, next: any) => {
  // 1. Get user subscription and plan details
  const { data: sub, error: subError } = await supabase
    .from('user_subscriptions')
    .select('*, plans(*)')
    .eq('user_id', req.user.id)
    .single();

  // If no subscription, create a FREE one automatically
  if (subError || !sub) {
    const { data: freePlan } = await supabase.from('plans').select('*').eq('name', 'FREE').single();
    if (freePlan) {
      const { data: newSub } = await supabase.from('user_subscriptions').insert({
        user_id: req.user.id,
        plan_id: freePlan.id,
        searches_used: 0
      }).select('*, plans(*)').single();
      req.subscription = newSub;
    } else {
      return res.status(500).json({ error: "Plans not configured." });
    }
  } else {
    req.subscription = sub;
  }

  // 2. Check limits
  const plan = req.subscription.plans;
  if (req.subscription.searches_used >= plan.monthly_search_limit) {
    return res.status(403).json({ 
      error: "Limite mensal atingido. Faça upgrade para continuar buscando.",
      limitReached: true 
    });
  }

  next();
};

const isAdmin = async (req: any, res: any, next: any) => {
  const { data: user, error } = await supabase.from('users').select('is_admin').eq('id', req.user.id).single();
  if (error || !user?.is_admin) {
    return res.status(403).json({ error: "Acesso negado. Apenas administradores." });
  }
  next();
};

// --- API Routes ---

// Admin Routes
app.get("/api/admin/stats", authenticateToken, isAdmin, async (req, res) => {
  try {
    const { data: usersCount } = await supabase.from('users').select('id', { count: 'exact' });
    const { data: leadsCount } = await supabase.from('leads').select('id', { count: 'exact' });
    const { data: searchesCount } = await supabase.from('searches').select('id', { count: 'exact' });
    
    const { data: recentLogs } = await supabase
      .from('usage_logs')
      .select('*, users(email)')
      .order('created_at', { ascending: false })
      .limit(10);

    res.json({
      totalUsers: usersCount?.length || 0,
      totalLeads: leadsCount?.length || 0,
      totalSearches: searchesCount?.length || 0,
      recentLogs
    });
  } catch (error: any) {
    res.status(500).json({ error: "Erro ao buscar estatísticas." });
  }
});

app.get("/api/admin/users", authenticateToken, isAdmin, async (req, res) => {
  try {
    const { data, error } = await supabase
      .from('users')
      .select('*, user_subscriptions(*, plans(*))')
      .order('created_at', { ascending: false });
    if (error) return res.status(400).json({ error: error.message });
    res.json(data);
  } catch (error: any) {
    res.status(500).json({ error: "Erro ao buscar usuários." });
  }
});

app.patch("/api/admin/users/:id/subscription", authenticateToken, isAdmin, async (req, res) => {
  try {
    const { planId } = req.body;
    const { error } = await supabase
      .from('user_subscriptions')
      .update({ plan_id: planId, searches_used: 0 })
      .eq('user_id', req.params.id);
    if (error) return res.status(400).json({ error: error.message });
    res.json({ message: "Plano do usuário atualizado." });
  } catch (error: any) {
    res.status(500).json({ error: "Erro ao atualizar assinatura." });
  }
});

app.get("/api/admin/plans", authenticateToken, isAdmin, async (req, res) => {
  try {
    const { data, error } = await supabase.from('plans').select('*').order('created_at', { ascending: true });
    if (error) return res.status(400).json({ error: error.message });
    res.json(data);
  } catch (error: any) {
    res.status(500).json({ error: "Erro ao buscar planos." });
  }
});

app.post("/api/admin/plans", authenticateToken, isAdmin, async (req, res) => {
  try {
    const { name, monthly_search_limit, max_results_per_search, requires_own_api_key } = req.body;
    const { data, error } = await supabase.from('plans').insert({
      name, monthly_search_limit, max_results_per_search, requires_own_api_key
    }).select().single();
    if (error) return res.status(400).json({ error: error.message });
    res.json(data);
  } catch (error: any) {
    res.status(500).json({ error: "Erro ao criar plano." });
  }
});

// Auth
app.post("/api/auth/register", async (req, res) => {
  try {
    const { email, password, fullName } = req.body;
    
    // 1. Create Auth User
    const { data: authUser, error: authError } = await supabase.auth.admin.createUser({
      email,
      password,
      email_confirm: true
    });

    if (authError) return res.status(400).json({ error: authError.message });
    if (!authUser.user) return res.status(500).json({ error: "Falha ao criar usuário no Supabase Auth." });

    // 2. Create User Profile
    const { error: dbError } = await supabase.from('users').insert({
      id: authUser.user.id,
      email,
      full_name: fullName
    });

    if (dbError) return res.status(400).json({ error: `Erro no banco de dados: ${dbError.message}. Você rodou a migração SQL no Supabase?` });

    // 3. Create initial FREE subscription
    const { data: freePlan } = await supabase.from('plans').select('*').eq('name', 'FREE').single();
    if (freePlan) {
      await supabase.from('user_subscriptions').insert({
        user_id: authUser.user.id,
        plan_id: freePlan.id
      });
    }

    const token = jwt.sign({ id: authUser.user.id, email }, process.env.JWT_SECRET || "secret");
    res.json({ token, user: { id: authUser.user.id, email, fullName } });
  } catch (error: any) {
    console.error("Register Error:", error);
    res.status(500).json({ error: "Erro interno no servidor durante o registro." });
  }
});

app.post("/api/auth/login", async (req, res) => {
  try {
    const { email, password } = req.body;
    const { data, error } = await supabase.auth.signInWithPassword({ email, password });

    if (error) return res.status(400).json({ error: error.message });

    const token = jwt.sign({ id: data.user.id, email }, process.env.JWT_SECRET || "secret");
    res.json({ token, user: { id: data.user.id, email } });
  } catch (error: any) {
    res.status(500).json({ error: "Erro interno no servidor durante o login." });
  }
});

// Global Error Handler
app.use((err: any, req: any, res: any, next: any) => {
  console.error(err.stack);
  res.status(500).json({ error: "Erro inesperado no servidor." });
});

// User Settings
app.get("/api/user/me", authenticateToken, async (req: any, res) => {
  const { data, error } = await supabase
    .from('users')
    .select('*, user_subscriptions(*, plans(*))')
    .eq('id', req.user.id)
    .single();
    
  if (error) return res.status(400).json({ error: error.message });
  res.json(data);
});

app.post("/api/user/api-key", authenticateToken, async (req: any, res) => {
  const { apiKey } = req.body;
  const encryptedKey = encrypt(apiKey);
  const { error } = await supabase.from('users').update({ google_maps_api_key: encryptedKey }).eq('id', req.user.id);
  if (error) return res.status(400).json({ error: error.message });
  res.json({ message: "API Key updated successfully" });
});

// Leads
app.get("/api/leads", authenticateToken, async (req: any, res) => {
  const { data, error } = await supabase.from('leads').select('*').eq('user_id', req.user.id).order('created_at', { ascending: false });
  if (error) return res.status(400).json({ error: error.message });
  res.json(data);
});

app.patch("/api/leads/:id", authenticateToken, async (req: any, res) => {
  const { status, notes } = req.body;
  const { data, error } = await supabase.from('leads').update({ status, notes }).eq('id', req.params.id).eq('user_id', req.user.id).select();
  if (error) return res.status(400).json({ error: error.message });
  res.json(data[0]);
});

// Categories
app.get("/api/categories", authenticateToken, async (req: any, res) => {
  const { data, error } = await supabase.from('categories').select('*').eq('user_id', req.user.id);
  if (error) return res.status(400).json({ error: error.message });
  res.json(data);
});

app.post("/api/categories", authenticateToken, async (req: any, res) => {
  const { name } = req.body;
  const { data, error } = await supabase.from('categories').insert({ user_id: req.user.id, name }).select();
  if (error) return res.status(400).json({ error: error.message });
  res.json(data[0]);
});

// Search History
app.get("/api/searches", authenticateToken, async (req: any, res) => {
  const { data, error } = await supabase.from('searches').select('*').eq('user_id', req.user.id).order('created_at', { ascending: false });
  if (error) return res.status(400).json({ error: error.message });
  res.json(data);
});

// Core Search Logic
app.post("/api/search", authenticateToken, validateSubscription, async (req: any, res) => {
  const { niche, location } = req.body;
  const subscription = req.subscription;
  const plan = subscription.plans;

  let apiKey = "";

  // 1. Determine API Key to use
  if (plan.requires_own_api_key) {
    const { data: user, error: userError } = await supabase.from('users').select('google_maps_api_key').eq('id', req.user.id).single();
    if (userError || !user?.google_maps_api_key) {
      return res.status(400).json({ error: "Plano PRO/ENTERPRISE exige sua própria Google Maps API Key nas configurações." });
    }
    apiKey = decrypt(user.google_maps_api_key);
  } else {
    apiKey = process.env.PLACES_API_KEY || "";
    if (!apiKey) return res.status(500).json({ error: "Sistema temporariamente indisponível (API Key não configurada)." });
  }

  try {
    // 2. Search Text (Places API New)
    const searchResponse = await axios.post(
      'https://places.googleapis.com/v1/places:searchText',
      { 
        textQuery: `${niche} in ${location}`,
        maxResultCount: plan.max_results_per_search
      },
      {
        headers: {
          'Content-Type': 'application/json',
          'X-Goog-Api-Key': apiKey,
          'X-Goog-FieldMask': 'places.id,places.displayName,places.formattedAddress,places.location,places.rating,places.userRatingCount,places.websiteUri,places.nationalPhoneNumber'
        }
      }
    );

    const places = searchResponse.data.places || [];
    
    // 3. Filter: No Website
    const leadsToSave = places.filter((p: any) => !p.websiteUri).map((p: any) => ({
      user_id: req.user.id,
      place_id: p.id,
      name: p.displayName.text,
      address: p.formattedAddress,
      phone: p.nationalPhoneNumber,
      rating: p.rating,
      user_ratings_total: p.userRatingCount,
      latitude: p.location.latitude,
      longitude: p.location.longitude,
      status: 'new'
    }));

    // 4. Save Search Record
    const { data: searchRecord } = await supabase.from('searches').insert({
      user_id: req.user.id,
      niche,
      location,
      results_count: leadsToSave.length
    }).select().single();

    // 5. Save Leads
    if (leadsToSave.length > 0) {
      const leadsWithSearchId = leadsToSave.map((l: any) => ({ ...l, search_id: searchRecord.id }));
      await supabase.from('leads').upsert(leadsWithSearchId, { onConflict: 'user_id,place_id' });
    }

    // 6. Update Usage
    await supabase.from('user_subscriptions')
      .update({ searches_used: subscription.searches_used + 1 })
      .eq('id', subscription.id);

    // 7. Log Usage
    await supabase.from('usage_logs').insert({
      user_id: req.user.id,
      plan_id: plan.id,
      searches_consumed: 1,
      places_requests_count: 1
    });

    res.json({ 
      searchId: searchRecord.id,
      leadsFound: leadsToSave.length,
      leads: leadsToSave,
      usage: {
        used: subscription.searches_used + 1,
        limit: plan.monthly_search_limit
      }
    });

  } catch (error: any) {
    console.error("Places API Error:", error.response?.data || error.message);
    res.status(500).json({ error: "Falha ao buscar leads na API do Google." });
  }
});

// --- Vite Integration ---
async function startServer() {
  if (process.env.NODE_ENV !== "production") {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: "spa",
    });
    app.use(vite.middlewares);
  } else {
    app.use(express.static(path.join(__dirname, "dist")));
    app.get("*", (req, res) => {
      res.sendFile(path.join(__dirname, "dist", "index.html"));
    });
  }

  app.listen(PORT, "0.0.0.0", () => {
    console.log(`Server running on http://localhost:${PORT}`);
  });
}

if (process.env.NODE_ENV !== "production") {
  startServer();
}

export default app;
