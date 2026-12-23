

import React, { useState } from "react";
import { loginUser } from "./api";

function Login({ onLogin }) {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  const handleLogin = async (e) => {
    e.preventDefault();
    setError("");

    if (!email || !password) {
      setError("Please enter email and password.");
      return;
    }

    try {
      setLoading(true);

      const data = await loginUser(email, password);

      // Save JWT token for protected API requests
      localStorage.setItem("token", data.token);

      // Open dashboard after successful login
      onLogin(data.user);

    } catch (err) {
      setError(
        err.message === "Failed to fetch"
          ? "Unable to connect to the backend. Please try again."
          : err.message
      );
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="login-container">
      <div className="login-box">
        <div className="login-logo">🛡️</div>

        <h1>MAATDS</h1>

        <p className="login-subtitle">
          Multi-Agent AI Threat Detection System
        </p>

        <h2>Welcome Back</h2>

        <p className="login-description">
          Sign in to access your Security Operations Center
        </p>

        <form onSubmit={handleLogin}>
          <input
            type="email"
            placeholder="Enter your email"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            required
          />

          <input
            type="password"
            placeholder="Enter your password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            required
          />

          {error && (
            <p style={{ color: "red", marginBottom: "12px" }}>
              {error}
            </p>
          )}

          <button
            type="submit"
            className="login-button"
            disabled={loading}
          >
            {loading ? "Signing in..." : "Sign In to SOC"}
          </button>
        </form>

        <p className="login-footer">
          🔒 Secure SOC Access
        </p>
      </div>
    </div>
  );
}

export default Login;
