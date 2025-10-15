import dotenv from "dotenv";
dotenv.config();

import express from "express";
import multer from "multer";
import cors from "cors";
import { v4 as uuidv4 } from "uuid";
import pdfjsLib from "pdfjs-dist/legacy/build/pdf.js";
import fs from "fs";
import path from "path";
import { createClient } from "@supabase/supabase-js";
import fetch from "node-fetch";
import bcrypt from "bcrypt";
import jwt from "jsonwebtoken";

global.DOMMatrix = class {};
global.Path2D = class {};

const app = express();
const PORT = process.env.PORT || 5000;
const JWT_SECRET = process.env.JWT_SECRET || "your-secret-key-change-this";

if (!process.env.SUPABASE_URL || !process.env.SUPABASE_SERVICE_ROLE_KEY) {
  console.error("Please set SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY in .env");
  process.exit(1);
}

const supabase = createClient(
  process.env.SUPABASE_URL,
  process.env.SUPABASE_SERVICE_ROLE_KEY
);

app.use(cors({ origin: "http://localhost:3000" }));
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

const UPLOADS_DIR = path.join(process.cwd(), "uploads");
if (!fs.existsSync(UPLOADS_DIR)) fs.mkdirSync(UPLOADS_DIR);

const storage = multer.memoryStorage();
const upload = multer({ storage });

const authenticateToken = (req, res, next) => {
  const authHeader = req.headers["authorization"];
  const token = authHeader && authHeader.split(" ")[1];

  if (!token) {
    console.log("❌ No token provided");
    return res.status(401).json({ error: "Access token required" });
  }

  jwt.verify(token, JWT_SECRET, (err, user) => {
    if (err) {
      console.log("❌ Token verification failed:", err.message);
      return res.status(403).json({ error: "Invalid or expired token" });
    }
    console.log("✅ Token verified for user:", user.email);
    req.user = user;
    next();
  });
};

app.post("/api/auth/register", async (req, res) => {
  try {
    const { name, email, password } = req.body;

    if (!name || !email || !password) {
      return res.status(400).json({ error: "All fields are required" });
    }

    if (password.length < 6) {
      return res.status(400).json({ error: "Password must be at least 6 characters" });
    }

    const { data: existingUser } = await supabase
      .from("users")
      .select("id")
      .eq("email", email)
      .single();

    if (existingUser) {
      return res.status(400).json({ error: "Email already exists" });
    }

    const passwordHash = await bcrypt.hash(password, 10);

    const { data: newUser, error } = await supabase
      .from("users")
      .insert([{ name, email, password_hash: passwordHash }])
      .select()
      .single();

    if (error) {
      console.error("User registration error:", error);
      return res.status(500).json({ error: "Failed to create user" });
    }

    const token = jwt.sign(
      { id: newUser.id, email: newUser.email, name: newUser.name },
      JWT_SECRET,
      { expiresIn: "7d" }
    );

    res.json({
      user: {
        id: newUser.id,
        name: newUser.name,
        email: newUser.email,
      },
      token,
    });
  } catch (err) {
    console.error("Registration error:", err);
    res.status(500).json({ error: "Registration failed" });
  }
});

app.post("/api/auth/login", async (req, res) => {
  try {
    const { email, password } = req.body;

    if (!email || !password) {
      return res.status(400).json({ error: "Email and password required" });
    }

    const { data: user, error } = await supabase
      .from("users")
      .select("*")
      .eq("email", email)
      .single();

    if (error || !user) {
      return res.status(401).json({ error: "Invalid email or password" });
    }

    const validPassword = await bcrypt.compare(password, user.password_hash);
    if (!validPassword) {
      return res.status(401).json({ error: "Invalid email or password" });
    }

    const token = jwt.sign(
      { id: user.id, email: user.email, name: user.name },
      JWT_SECRET,
      { expiresIn: "7d" }
    );

    res.json({
      user: {
        id: user.id,
        name: user.name,
        email: user.email,
      },
      token,
    });
  } catch (err) {
    console.error("Login error:", err);
    res.status(500).json({ error: "Login failed" });
  }
});

app.get("/api/chats", authenticateToken, async (req, res) => {
  try {
    const { data: chats, error } = await supabase
      .from("chats")
      .select(`
        *,
        uploaded_pdfs (
          id,
          name
        )
      `)
      .eq("user_id", req.user.id)
      .order("updated_at", { ascending: false });

    if (error) {
      console.error("Fetch chats error:", error);
      return res.status(500).json({ error: "Failed to fetch chats" });
    }

    res.json({ chats: chats || [] });
  } catch (err) {
    console.error("Get chats error:", err);
    res.status(500).json({ error: "Failed to get chats" });
  }
});

app.post("/api/chats", authenticateToken, async (req, res) => {
  try {
    const { title, pdfId } = req.body;

    const { data: newChat, error } = await supabase
      .from("chats")
      .insert([{ 
        user_id: req.user.id, 
        title: title || "New Chat",
        pdf_id: pdfId || null
      }])
      .select()
      .single();

    if (error) {
      console.error("Create chat error:", error);
      return res.status(500).json({ error: "Failed to create chat" });
    }

    res.json({ chat: newChat });
  } catch (err) {
    console.error("Create chat error:", err);
    res.status(500).json({ error: "Failed to create chat" });
  }
});

app.put("/api/chats/:chatId", authenticateToken, async (req, res) => {
  try {
    const { chatId } = req.params;
    const { title } = req.body;

    const { data: updatedChat, error } = await supabase
      .from("chats")
      .update({ title, updated_at: new Date().toISOString() })
      .eq("id", chatId)
      .eq("user_id", req.user.id)
      .select()
      .single();

    if (error) {
      console.error("Update chat error:", error);
      return res.status(500).json({ error: "Failed to update chat" });
    }

    res.json({ chat: updatedChat });
  } catch (err) {
    console.error("Update chat error:", err);
    res.status(500).json({ error: "Failed to update chat" });
  }
});

app.delete("/api/chats/:chatId", authenticateToken, async (req, res) => {
  try {
    const { chatId } = req.params;

    await supabase.from("messages").delete().eq("chat_id", chatId);

    const { error } = await supabase
      .from("chats")
      .delete()
      .eq("id", chatId)
      .eq("user_id", req.user.id);

    if (error) {
      console.error("Delete chat error:", error);
      return res.status(500).json({ error: "Failed to delete chat" });
    }

    res.json({ success: true });
  } catch (err) {
    console.error("Delete chat error:", err);
    res.status(500).json({ error: "Failed to delete chat" });
  }
});

app.get("/api/chats/:chatId/messages", authenticateToken, async (req, res) => {
  try {
    const { chatId } = req.params;

    const { data: chat } = await supabase
      .from("chats")
      .select("id")
      .eq("id", chatId)
      .eq("user_id", req.user.id)
      .single();

    if (!chat) {
      return res.status(404).json({ error: "Chat not found" });
    }

    const { data: messages, error } = await supabase
      .from("messages")
      .select("*")
      .eq("chat_id", chatId)
      .order("created_at", { ascending: true });

    if (error) {
      console.error("Fetch messages error:", error);
      return res.status(500).json({ error: "Failed to fetch messages" });
    }

    res.json({ messages: messages || [] });
  } catch (err) {
    console.error("Get messages error:", err);
    res.status(500).json({ error: "Failed to get messages" });
  }
});

app.post("/api/chats/:chatId/messages", authenticateToken, async (req, res) => {
  try {
    const { chatId } = req.params;
    const { role, content } = req.body;

    const { data: chat } = await supabase
      .from("chats")
      .select("id")
      .eq("id", chatId)
      .eq("user_id", req.user.id)
      .single();

    if (!chat) {
      return res.status(404).json({ error: "Chat not found" });
    }

    const { data: newMessage, error } = await supabase
      .from("messages")
      .insert([{ chat_id: chatId, role, content }])
      .select()
      .single();

    if (error) {
      console.error("Save message error:", error);
      return res.status(500).json({ error: "Failed to save message" });
    }

    await supabase
      .from("chats")
      .update({ updated_at: new Date().toISOString() })
      .eq("id", chatId);

    res.json({ message: newMessage });
  } catch (err) {
    console.error("Save message error:", err);
    res.status(500).json({ error: "Failed to save message" });
  }
});

app.get("/api/files", authenticateToken, async (req, res) => {
  try {
    console.log("📁 Fetching files for user:", req.user.id);

    const { data: userFiles, error: userFilesError } = await supabase
      .from("user_files")
      .select("*")
      .eq("user_id", req.user.id)
      .order("uploaded_at", { ascending: false });

    if (userFilesError) {
      console.error("❌ Fetch user_files error:", userFilesError);
      return res.status(500).json({ error: "Failed to fetch user files" });
    }
    if (!userFiles || userFiles.length === 0) {
      console.log("📁 No files found for user");
      return res.json({ files: [] });
    }

    const fileIds = userFiles.map(f => f.file_id);

    const { data: pdfDetails, error: pdfError } = await supabase
      .from("uploaded_pdfs")
      .select("id, name, text")
      .in("id", fileIds);

    if (pdfError) {
      console.error("❌ Fetch PDF details error:", pdfError);
      return res.json({ 
        files: userFiles.map(f => ({
          file_id: f.file_id,
          name: f.name,
          size: f.size,
          uploaded_at: f.uploaded_at
        }))
      });
    }

    const filesWithDetails = userFiles.map(uf => {
      const pdfDetail = pdfDetails?.find(p => p.id === uf.file_id);
      return {
        file_id: uf.file_id,
        name: uf.name,
        size: uf.size,
        uploaded_at: uf.uploaded_at,
        pdf: pdfDetail || null
      };
    });

    console.log(`✅ Found ${filesWithDetails.length} files`);
    res.json({ files: filesWithDetails });

  } catch (err) {
    console.error("❌ Get files error:", err);
    res.json({ files: [] });
  }
});

async function extractTextFromPDF(buffer) {
  const uint8Array = new Uint8Array(buffer);
  const pdf = await pdfjsLib.getDocument({ data: uint8Array }).promise;
  let fullText = "";
  for (let i = 1; i <= pdf.numPages; i++) {
    const page = await pdf.getPage(i);
    const content = await page.getTextContent();
    fullText += content.items.map((item) => item.str).join(" ") + "\n";
  }
  return fullText.trim();
}

function chunkText(text, chunkSize = 500) {
  const words = text.split(/\s+/);
  const chunks = [];
  let current = [];
  for (let w of words) {
    if (current.join(" ").length + w.length > chunkSize) {
      chunks.push(current.join(" "));
      current = [];
    }
    current.push(w);
  }
  if (current.length) chunks.push(current.join(" "));
  return chunks;
}

async function generateEmbedding(text) {
  if (!text || !text.trim()) return [];
  try {
    const res = await fetch("http://localhost:11434/api/embeddings", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        model: "nomic-embed-text",
        prompt: text,
      }),
    });
    const data = await res.json();
    return data.embedding || [];
  } catch (err) {
    console.error("Embedding generation error:", err);
    return [];
  }
}

function cosineSimilarity(vecA, vecB) {
  let dot = 0.0;
  let normA = 0.0;
  let normB = 0.0;
  for (let i = 0; i < vecA.length; i++) {
    dot += vecA[i] * vecB[i];
    normA += vecA[i] * vecA[i];
    normB += vecB[i] * vecB[i];
  }
  return dot / (Math.sqrt(normA) * Math.sqrt(normB) + 1e-8);
}

async function chatWithOllama(context, question) {
  try {
    const res = await fetch("http://localhost:11434/api/chat", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        model: "llama3:latest",
        stream: true,
        messages: [
          {
            role: "user",
            content: `Answer the question using the following context:\n\n${context}\n\nQuestion: ${question}`,
          },
        ],
      }),
    });

    if (!res.body) throw new Error("No response body from Ollama");

    let finalAnswer = "";

    for await (const chunk of res.body) {
      const text = Buffer.from(chunk).toString("utf8").trim();
      if (!text) continue;

      const lines = text.split("\n").filter(Boolean);
      for (const line of lines) {
        try {
          const parsed = JSON.parse(line);
          if (parsed.message?.content) finalAnswer += parsed.message.content;
        } catch {}
      }
    }

    return finalAnswer.trim() || "No response generated";
  } catch (err) {
    console.error("Ollama chat error:", err.message || err);
    return "Failed to get answer from Ollama";
  }
}

app.post("/api/upload-pdf", authenticateToken, upload.single("pdf"), async (req, res) => {
  try {
    if (!req.file) return res.status(400).json({ error: "No file uploaded" });

    console.log("📄 Uploading PDF for user:", req.user.id);

    const fileId = uuidv4();
    const text = await extractTextFromPDF(req.file.buffer);

    const filePath = path.join(UPLOADS_DIR, `${fileId}-${req.file.originalname}`);
    fs.writeFileSync(filePath, req.file.buffer);

    const { error: upError } = await supabase
      .from("uploaded_pdfs")
      .insert([{ id: fileId, name: req.file.originalname, path: filePath, text }]);

    if (upError) {
      console.error("Supabase insert error (uploaded_pdfs):", upError);
      return res.status(500).json({ error: "Failed to save PDF metadata" });
    }

    const { error: userFileError } = await supabase
      .from("user_files")
      .insert([{
        user_id: req.user.id,
        file_id: fileId,
        name: req.file.originalname,
        size: req.file.size
      }]);

    if (userFileError) {
      console.error("Supabase insert error (user_files):", userFileError);
      return res.status(500).json({ error: "Failed to link file to user" });
    }

    const chunks = chunkText(text, 1000);
    let saved = 0;

    for (const chunk of chunks) {
      const chunkId = uuidv4();
      const embedding = await generateEmbedding(chunk);

      const payload = {
        id: chunkId,
        pdf_id: fileId,
        chunk,
        embedding: embedding.length ? embedding : null,
        created_at: new Date().toISOString(),
      };

      const { error: chunkErr } = await supabase.from("pdf_chunks").insert([payload]);
      if (chunkErr) {
        console.error("Supabase insert pdf_chunks error:", chunkErr);
      } else {
        saved++;
      }
    }

    console.log("✅ PDF uploaded successfully:", fileId);
    res.json({ message: "Uploaded and processed", fileId, chunks: chunks.length, saved });
  } catch (err) {
    console.error("Upload PDF error:", err);
    res.status(500).json({ error: "Failed to upload PDF" });
  }
});

app.delete("/api/files/:fileId", authenticateToken, async (req, res) => {
  try {
    const { fileId } = req.params;

    console.log("🗑️ Deleting file:", fileId, "for user:", req.user.id);

    const { error: userFileError } = await supabase
      .from("user_files")
      .delete()
      .eq("file_id", fileId)
      .eq("user_id", req.user.id);

    if (userFileError) {
      console.error("Delete user_files error:", userFileError);
      return res.status(500).json({ error: "Failed to delete file" });
    }

    await supabase.from("pdf_chunks").delete().eq("pdf_id", fileId);

    await supabase.from("uploaded_pdfs").delete().eq("id", fileId);

    console.log("✅ File deleted successfully");
    res.json({ success: true });
  } catch (err) {
    console.error("Delete file error:", err);
    res.status(500).json({ error: "Failed to delete file" });
  }
});

app.post("/api/chat", authenticateToken, async (req, res) => {
  try {
    const { message, fileIds, chatId } = req.body;
    if (!message || !fileIds || fileIds.length === 0)
      return res.status(400).json({ error: "No message or PDFs provided" });

    console.log("💬 Chat request from user:", req.user.id);

    let activeChatId = chatId;

    if (!activeChatId) {
      const title = message.length > 50 ? message.substring(0, 50) + "..." : message;
      const { data: newChat, error: chatError } = await supabase
        .from("chats")
        .insert([{ 
          user_id: req.user.id, 
          title,
          pdf_id: fileIds[0]
        }])
        .select()
        .single();

      if (chatError) {
        console.error("Create chat error:", chatError);
        return res.status(500).json({ error: "Failed to create chat" });
      }

      activeChatId = newChat.id;
    }

    const { error: userMsgError } = await supabase
      .from("messages")
      .insert([{ 
        chat_id: activeChatId, 
        role: "user", 
        content: message 
      }]);

    if (userMsgError) {
      console.error("Save user message error:", userMsgError);
    }

    const queryEmbedding = await generateEmbedding(message);

    const { data: chunksData, error } = await supabase
      .from("pdf_chunks")
      .select("chunk, embedding")
      .in("pdf_id", fileIds);

    if (error) {
      console.error("Supabase fetch pdf_chunks error:", error);
      return res.status(500).json({ error: "Failed to fetch chunks" });
    }

    const topChunks = chunksData
      .map((chunk) => {
        const score = chunk.embedding ? cosineSimilarity(queryEmbedding, chunk.embedding) : 0;
        return { ...chunk, score };
      })
      .sort((a, b) => b.score - a.score)
      .slice(0, 5);

    const context = topChunks.map((c) => c.chunk).join("\n\n");

    const answer = await chatWithOllama(context, message);

    const { error: assistantMsgError } = await supabase
      .from("messages")
      .insert([{ 
        chat_id: activeChatId, 
        role: "assistant", 
        content: answer 
      }]);

    if (assistantMsgError) {
      console.error("Save assistant message error:", assistantMsgError);
    }

    await supabase
      .from("chats")
      .update({ updated_at: new Date().toISOString() })
      .eq("id", activeChatId);

    console.log("✅ Chat response sent");
    res.json({ answer, chatId: activeChatId });
  } catch (err) {
    console.error("Chat error:", err);
    res.status(500).json({ error: "Failed to get answer" });
  }
});

app.listen(PORT, () => console.log(`🚀 Server running on port ${PORT}`));