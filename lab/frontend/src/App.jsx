import { useCallback, useEffect, useState } from 'react'
import { api, getToken, setToken } from './api.js'

function Auth({ onAuth }) {
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState('')

  const submit = async (mode) => {
    setError('')
    try {
      const { access_token } = await api(`/api/auth/${mode}`, {
        method: 'POST',
        body: { email, password },
      })
      setToken(access_token)
      onAuth()
    } catch (err) {
      setError(err.message)
    }
  }

  return (
    <section className="card">
      <h2>Sign in</h2>
      <input placeholder="Email" value={email} onChange={(e) => setEmail(e.target.value)} />
      <input
        placeholder="Password (8+ characters)"
        type="password"
        value={password}
        onChange={(e) => setPassword(e.target.value)}
      />
      <div className="row">
        <button onClick={() => submit('login')}>Log in</button>
        <button className="secondary" onClick={() => submit('register')}>Register</button>
      </div>
      {error && <p className="error">{error}</p>}
    </section>
  )
}

function Products({ onOrdered }) {
  const [products, setProducts] = useState([])
  const [query, setQuery] = useState('')
  const [form, setForm] = useState({ name: '', price: '', stock: '' })
  const [message, setMessage] = useState('')

  const load = useCallback(async () => {
    const params = query ? `?q=${encodeURIComponent(query)}` : ''
    setProducts(await api(`/api/products${params}`))
  }, [query])

  useEffect(() => {
    load().catch((err) => setMessage(err.message))
  }, [load])

  const create = async (event) => {
    event.preventDefault()
    try {
      await api('/api/products', {
        method: 'POST',
        body: { name: form.name, price: form.price, stock: Number(form.stock), description: '' },
      })
      setForm({ name: '', price: '', stock: '' })
      await load()
    } catch (err) {
      setMessage(err.message)
    }
  }

  const order = async (productId) => {
    try {
      await api('/api/orders', { method: 'POST', body: { product_id: productId, quantity: 1 } })
      setMessage('Order placed')
      await load()
      onOrdered()
    } catch (err) {
      setMessage(err.message)
    }
  }

  return (
    <section className="card">
      <h2>Products</h2>
      <input placeholder="Search" value={query} onChange={(e) => setQuery(e.target.value)} />
      <table>
        <thead>
          <tr><th>Name</th><th>Price</th><th>Stock</th><th /></tr>
        </thead>
        <tbody>
          {products.map((p) => (
            <tr key={p.id}>
              <td>{p.name}</td>
              <td>{p.price}</td>
              <td>{p.stock}</td>
              <td><button disabled={p.stock < 1} onClick={() => order(p.id)}>Buy</button></td>
            </tr>
          ))}
        </tbody>
      </table>
      <form className="row" onSubmit={create}>
        <input placeholder="Name" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} />
        <input placeholder="Price" value={form.price} onChange={(e) => setForm({ ...form, price: e.target.value })} />
        <input placeholder="Stock" value={form.stock} onChange={(e) => setForm({ ...form, stock: e.target.value })} />
        <button type="submit">Add</button>
      </form>
      {message && <p className="muted">{message}</p>}
    </section>
  )
}

function Orders({ refresh }) {
  const [orders, setOrders] = useState([])

  useEffect(() => {
    api('/api/orders').then(setOrders).catch(() => setOrders([]))
  }, [refresh])

  return (
    <section className="card">
      <h2>My orders</h2>
      <ul>
        {orders.map((o) => (
          <li key={o.id}>#{o.id} · product {o.product_id} × {o.quantity} · {o.total} · {o.status}</li>
        ))}
      </ul>
    </section>
  )
}

function Uploads() {
  const [result, setResult] = useState('')

  const upload = async (event) => {
    const file = event.target.files[0]
    if (!file) return
    const form = new FormData()
    form.append('file', file)
    try {
      const data = await api('/api/uploads', { method: 'POST', form })
      setResult(`Uploaded ${data.original_name} (${data.mime_type})`)
    } catch (err) {
      setResult(err.message)
    }
  }

  return (
    <section className="card">
      <h2>Upload</h2>
      <input type="file" onChange={upload} />
      {result && <p className="muted">{result}</p>}
    </section>
  )
}

function Rates() {
  const [rates, setRates] = useState(null)

  useEffect(() => {
    api('/api/rates').then(setRates).catch(() => setRates(null))
  }, [])

  if (!rates?.rates) return null
  return (
    <section className="card">
      <h2>Rates ({rates.base})</h2>
      <p className="muted">
        {Object.entries(rates.rates).slice(0, 5).map(([k, v]) => `${k} ${v}`).join(' · ')}
      </p>
    </section>
  )
}

export default function App() {
  const [authed, setAuthed] = useState(Boolean(getToken()))
  const [refresh, setRefresh] = useState(0)

  return (
    <main>
      <header className="row">
        <h1>Lab Shop</h1>
        {authed && (
          <button className="secondary" onClick={() => { setToken(null); setAuthed(false) }}>
            Log out
          </button>
        )}
      </header>
      {!authed ? (
        <Auth onAuth={() => setAuthed(true)} />
      ) : (
        <>
          <Products onOrdered={() => setRefresh((n) => n + 1)} />
          <Orders refresh={refresh} />
          <Uploads />
          <Rates />
        </>
      )}
    </main>
  )
}
