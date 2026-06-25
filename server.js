import express from 'express';
import mongoose from 'mongoose';
import cors from 'cors';
import dotenv from 'dotenv';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';

dotenv.config();

const app = express();
const PORT = process.env.PORT || 5000;

// Middleware
app.use(cors());
app.use(express.json());

// MongoDB Connection
const MONGODB_URI = process.env.MONGODB_URI || 'mongodb://127.0.0.1:27017/college-ms';
mongoose.connect(MONGODB_URI)
  .then(() => console.log('Connected to MongoDB database successfully'))
  .catch((err) => {
    console.error('Error connecting to MongoDB database:', err.message);
    console.log('Please ensure MongoDB is installed and running locally on your machine.');
  });

// User Schema & Model
const userSchema = new mongoose.Schema({
  fullname: {
    type: String,
    required: [true, 'Full name is required'],
    trim: true,
  },
  regno: {
    type: String,
    required: [true, 'Register number is required'],
    unique: true,
    trim: true,
  },
  department: {
    type: String,
    required: [true, 'Department is required'],
    trim: true,
  },
  email: {
    type: String,
    required: [true, 'Email address is required'],
    unique: true,
    trim: true,
    lowercase: true,
  },
  phone: {
    type: String,
    required: [true, 'Phone number is required'],
    trim: true,
  },
  password: {
    type: String,
    required: [true, 'Password is required'],
    minlength: [6, 'Password must be at least 6 characters long'],
  },
}, { timestamps: true });

const User = mongoose.model('User', userSchema);

// API Routes

// @route   POST /api/auth/signup
// @desc    Register a new student
app.post('/api/auth/signup', async (req, res) => {
  try {
    const { fullname, regno, department, email, phone, password } = req.body;

    // Check for missing fields
    if (!fullname || !regno || !department || !email || !phone || !password) {
      return res.status(400).json({ message: 'All fields are required' });
    }

    // Check if user already exists (by email or register number)
    const existingEmail = await User.findOne({ email: email.toLowerCase() });
    if (existingEmail) {
      return res.status(400).json({ message: 'A student with this email address already exists' });
    }

    const existingRegno = await User.findOne({ regno });
    if (existingRegno) {
      return res.status(400).json({ message: 'A student with this register number already exists' });
    }

    // Hash password
    const salt = await bcrypt.genSalt(10);
    const hashedPassword = await bcrypt.hash(password, salt);

    // Create user
    const newUser = new User({
      fullname,
      regno,
      department,
      email: email.toLowerCase(),
      phone,
      password: hashedPassword,
    });

    await newUser.save();

    res.status(201).json({
      success: true,
      message: 'Account Created Successfully!',
    });
  } catch (err) {
    console.error('Signup error:', err);
    res.status(500).json({ message: 'Internal Server Error' });
  }
});

// @route   POST /api/auth/login
// @desc    Authenticate user and get token
app.post('/api/auth/login', async (req, res) => {
  try {
    const { username, password } = req.body;

    if (!username || !password) {
      return res.status(400).json({ message: 'Username and password are required' });
    }

    // Search user by email OR register number
    const user = await User.findOne({
      $or: [
        { email: username.toLowerCase().trim() },
        { regno: username.trim() }
      ]
    });

    if (!user) {
      return res.status(400).json({ message: 'Invalid register number/email or password' });
    }

    // Check password
    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch) {
      return res.status(400).json({ message: 'Invalid register number/email or password' });
    }

    // Create JWT
    const payload = {
      user: {
        id: user._id,
      }
    };

    const token = jwt.sign(
      payload,
      process.env.JWT_SECRET || 'supersecretkeyforcollegecms',
      { expiresIn: '7d' }
    );

    res.json({
      success: true,
      message: 'Login Successful!',
      token,
      user: {
        id: user._id,
        fullname: user.fullname,
        regno: user.regno,
        department: user.department,
        email: user.email,
        phone: user.phone,
      }
    });
  } catch (err) {
    console.error('Login error:', err);
    res.status(500).json({ message: 'Internal Server Error' });
  }
});

// Start server
app.listen(PORT, () => {
  console.log(`Server is running on port ${PORT}`);
});
