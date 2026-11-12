import axios from 'axios'

const api = axios.create({ baseURL: '/api' })

// Attach the JWT to every request.
api.interceptors.request.use((config) => {
  const token = localStorage.getItem('token')
  if (token) config.headers.Authorization = `Bearer ${token}`
  return config
})

// Callbacks run after every successful non-GET request (see syncActivity.js).
const mutationHooks = new Set()
export function onMutation(fn) {
  mutationHooks.add(fn)
  return () => mutationHooks.delete(fn)
}

// Bounce to login on 401.
api.interceptors.response.use(
  (r) => {
    const method = (r.config?.method || 'get').toLowerCase()
    if (method !== 'get' && method !== 'head') {
      mutationHooks.forEach((fn) => { try { fn(r.config) } catch { /* never break the caller */ } })
    }
    return r
  },
  (error) => {
    if (error.response?.status === 401 && !location.pathname.startsWith('/login')) {
      localStorage.removeItem('token')
      location.href = '/login'
    }
    return Promise.reject(error)
  }
)

export default api
