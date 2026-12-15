
import React, { useState } from "react";

function Login({ onLogin }) {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");

  const handleLogin = (e) => {
    e.preventDefault();

    if (!email || !password) {
      alert("Please enter email and password");
      return;
    }

    // Open SOC Dashboard
    onLogin();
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
          />

          <input
            type="password"
            placeholder="Enter your password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
          />

          <button type="submit" className="login-button">
            Sign In to SOC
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
