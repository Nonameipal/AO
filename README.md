# auth

Проверка access-токенов auth-service для сервисов ActiveOne.

Токен подписан RS256. Сервис скачивает публичные ключи с auth-service (JWKS) и проверяет токен сам,
без запроса к auth-service на каждый запрос. Если auth-service временно недоступен, сервис продолжает
работать на уже скачанных ключах.

## Подключение Go-сервиса

**1. Зависимость**

```bash
go get github.com/Nonameipal/AO@v1.0.1
```

**2. Переменные окружения**

| Переменная | Обязательна | По умолчанию |
|---|---|---|
| `AUTH_JWKS_URL` | да | — (обычно `http://auth-service:8000/.well-known/jwks.json`) |
| `AUTH_ISSUER` | нет | `auth-service` |
| `AUTH_AUDIENCE` | нет | `internal` |

**3. Создать middleware при старте** (в `app.Run()`)

```go
import auth "github.com/Nonameipal/AO"

authMiddleware, err := auth.NewFromEnv(ctx)
if err != nil {
	return err
}
```

`ctx` — контекст приложения: пока он жив, ключи обновляются в фоне.

**4. Закрыть маршруты**

```go
r.Handle("/api/documents", authMiddleware.RequireAuth(http.HandlerFunc(h.List))).Methods(http.MethodGet)


r.Handle("/api/documents/{id}", authMiddleware.RequireAuth(
	authMiddleware.RequireRoles(auth.RoleSuperAdmin)(http.HandlerFunc(h.Delete)),
)).Methods(http.MethodDelete)
```

Работает с любым роутером: `gorilla/mux`, `chi`, `http.ServeMux`.

**5. Данные пользователя в хендлере**

```go
claims, _ := auth.ClaimsFromContext(r.Context())
```

**6. Роли в своём сервисе** (с v1.3.0)

У сотрудника может быть несколько ролей в одном сервисе.

```go
claims.HasServiceRole("currency", "compliance", "internal_audit") // есть хотя бы одна из ролей
claims.ServiceRoles("onboarding")                                 // ["hr", "mentor"] или пусто
```

Роли выдаются в auth-service: `POST /auth/employees/{id}/roles/{service}`. Новая роль попадает в токен при следующем обновлении, не позже чем через 10 минут.

Общей роли `basic` нет (с v1.4.0): токен получает любой, кто вошёл, а доступ к сервису даёт только роль этого сервиса. Тип аккаунта — `claims.AccountType` (`auth.AccountAD`, `auth.AccountHR`, `auth.AccountCandidate`), например чат не пускает кандидатов:

```go
if claims.AccountType == auth.AccountCandidate { /* 403 */ }
```

### Ответы middleware

| Ситуация | Код | Тело |
|---|---|---|
| нет заголовка `Authorization: Bearer ...` | 401 | `{"error": "требуется авторизация"}` |
| токен поддельный, просрочен, чужой `iss`/`aud` | 401 | `{"error": "токен недействителен"}` |
| нет нужной роли | 403 | `{"error": "недостаточно прав"}` |
| ключи ещё ни разу не скачаны (auth-service недоступен при старте) | 503 | `{"error": "сервис авторизации временно недоступен"}` |

## Подключение C#-сервиса (ASP.NET Core)

Пакет `Microsoft.AspNetCore.Authentication.JwtBearer`. В `Program.cs`:

```csharp
builder.Services
    .AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(options =>
    {
        options.Authority = "http://auth-service:8000";   
        options.RequireHttpsMetadata = false;             
        options.MapInboundClaims = false;                 
        options.TokenValidationParameters = new TokenValidationParameters
        {
            ValidIssuer = "auth-service",
            ValidAudience = "internal",
            ValidAlgorithms = new[] { SecurityAlgorithms.RsaSha256 },
            RoleClaimType = "role",
            NameClaimType = "login",
            ClockSkew = TimeSpan.FromSeconds(30),
        };
    });

app.UseAuthentication();
app.UseAuthorization();
```

Дальше обычные `[Authorize]` и `[Authorize(Roles = "super_admin")]`.

## Docker: общая сеть

У каждой команды свой `docker-compose.yml`, а контейнеры видят друг друга через общую сеть.
Сеть создаётся один раз на сервере:

```bash
docker network create activeone
```

В `docker-compose.yml` каждого сервиса:

```yaml
services:
  my-service:
    environment:
      - AUTH_JWKS_URL=http://auth-service:8000/.well-known/jwks.json
    networks:
      - activeone

networks:
  activeone:
    external: true
```

## Содержимое токена

| Поле | Тип | Описание |
|---|---|---|
| `sub` | string | userId сотрудника |
| `employeeId` | int | ID сотрудника |
| `login` | string | логин |
| `firstName`, `lastName`, `email` | string | ФИО и почта |
| `departmentId`, `positionId` | int | отдел и должность; `0`, если ещё не заданы |
| `subDepartmentId` | int, может отсутствовать | подотдел |
| `role` | string, может отсутствовать | `super_admin`; у остальных поля нет |
| `roles` | object, может отсутствовать | роли в сервисах: `{"currency": ["operator"], "onboarding": ["hr", "mentor"]}` |
| `accountType` | string | `ad` — вход через AD, `hr` — аккаунт HR, `candidate` — кандидат Onboarding (с v1.4.0) |
| `iss`, `aud`, `exp`, `iat`, `jti` | | стандартные поля JWT |

Access-токен живёт 10 минут.

## Версии

Версии — git-теги `vX.Y.Z`.

- `Z` (v1.0.**1**) — исправления, ничего не ломают.
- `Y` (v1.**1**.0) — новое без поломок (например, новое поле в токене).
- `X` (v**2**.0.0) — ломающие изменения. Путь модуля тогда меняется на `github.com/Nonameipal/AO/v2`.

Обновление сервиса: `go get github.com/Nonameipal/AO@vX.Y.Z`.
