module.exports = {
  apps: [{
    name: "revchain",
    script: "server.js",
    cwd: "/home/wwalld/subdominios/revchain.alldaex.co",
    env: { NODE_ENV: "production" },
    time: true,
    watch: true,
    ignore_watch: [
      "db.json",
      "outs",
      "uploads",
      "node_modules",
      "static",
      "views",
      "*.log"
    ],
    instances: 1,
    autorestart: true,
    max_restarts: 10,
    min_uptime: "10s"
  }]
}
