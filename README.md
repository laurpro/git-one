# PHP GET Variable Sanitizer

A comprehensive PHP class for sanitizing GET variables and user input to prevent XSS, SQL injection, and other security vulnerabilities.

## Features

- **Multiple Sanitization Methods**: String, integer, float, email, URL, HTML, and more
- **XSS Prevention**: Removes malicious scripts and converts special characters
- **Flexible**: Sanitize individual parameters or batch process multiple inputs
- **Easy to Use**: Simple static methods with sensible defaults
- **Type-Safe**: Validates and sanitizes data according to expected types
- **No Dependencies**: Pure PHP with no external libraries required

## Installation

Simply include the `Sanitizer.php` file in your project:

```php
require_once 'Sanitizer.php';
```

## Quick Start

### Basic Usage

```php
// Sanitize a single GET parameter
$name = Sanitizer::get('name', 'string');
$age = Sanitizer::get('age', 'integer', 0); // with default value
$email = Sanitizer::get('email', 'email');
```

### Batch Sanitization

```php
// Define sanitization rules
$rules = [
    'id' => 'integer',
    'username' => 'alphanumeric',
    'email' => 'email',
    'active' => 'boolean'
];

// Sanitize all at once
$sanitized = Sanitizer::sanitizeGet($rules);
```

## Available Methods

### String Sanitization

Removes XSS attempts, strips tags, and converts special characters:

```php
$clean = Sanitizer::string($_GET['input']);
$clean = Sanitizer::string($_GET['input'], false); // Keep HTML tags but encode them
```

### Integer Sanitization

Ensures the value is a valid integer:

```php
$id = Sanitizer::integer($_GET['id']);
```

### Integer with Range

Validates integer within a specified range:

```php
// Limit page number between 1 and 100, default to 1
$page = Sanitizer::integerRange($_GET['page'], 1, 100, 1);
```

### Float Sanitization

Sanitizes decimal/float values:

```php
$price = Sanitizer::float($_GET['price']);
```

### Email Sanitization

Validates and sanitizes email addresses:

```php
$email = Sanitizer::email($_GET['email']);
// Returns sanitized email or false if invalid
```

### URL Sanitization

Validates and sanitizes URLs:

```php
$url = Sanitizer::url($_GET['website']);
// Returns sanitized URL or false if invalid
```

### HTML Sanitization

Allows specific safe HTML tags while removing dangerous ones:

```php
$html = Sanitizer::html($_GET['content'], ['p', 'br', 'strong', 'em']);
```

### Array Sanitization

Sanitizes all elements in an array:

```php
$tags = Sanitizer::array($_GET['tags'], function($item) {
    return Sanitizer::string($item);
});
```

### Boolean Sanitization

Converts various boolean representations to true/false:

```php
$active = Sanitizer::boolean($_GET['active']);
// Accepts: true, false, 1, 0, "1", "0", "yes", "no", "on", "off"
```

### Alphanumeric Sanitization

Removes all non-alphanumeric characters:

```php
$username = Sanitizer::alphanumeric($_GET['username']);
$title = Sanitizer::alphanumeric($_GET['title'], true); // Allow spaces
```

### Filename Sanitization

Sanitizes filenames to prevent path traversal attacks:

```php
$filename = Sanitizer::filename($_GET['file']);
// Removes ../,  ../, and other dangerous patterns
```

### SQL LIKE Sanitization

Escapes wildcards for SQL LIKE queries (still use prepared statements!):

```php
$search = Sanitizer::sqlLike($_GET['search']);
// Escapes %, _, and \ characters
```

## Real-World Examples

### User Registration Form

```php
require_once 'Sanitizer.php';

$rules = [
    'username' => 'alphanumeric',
    'email' => 'email',
    'age' => 'integer',
    'website' => 'url',
    'bio' => 'string'
];

$userData = Sanitizer::sanitizeGet($rules);

if ($userData['email'] === false) {
    die('Invalid email address');
}

// Use $userData safely in your application
```

### Search Functionality

```php
$searchParams = [
    'query' => Sanitizer::string($_GET['q'] ?? ''),
    'category' => Sanitizer::integer($_GET['category'] ?? 0),
    'min_price' => Sanitizer::float($_GET['min'] ?? 0),
    'max_price' => Sanitizer::float($_GET['max'] ?? 0),
    'sort' => Sanitizer::alphanumeric($_GET['sort'] ?? 'relevance')
];

// Safe to use in database queries (with prepared statements)
```

### Pagination

```php
$page = Sanitizer::integerRange($_GET['page'] ?? 1, 1, 1000, 1);
$perPage = Sanitizer::integerRange($_GET['limit'] ?? 20, 10, 100, 20);

$offset = ($page - 1) * $perPage;
```

### File Upload

```php
$uploadedFile = $_FILES['file']['name'];
$safeFilename = Sanitizer::filename($uploadedFile);

$allowedExtensions = ['jpg', 'png', 'pdf'];
$extension = strtolower(pathinfo($safeFilename, PATHINFO_EXTENSION));

if (!in_array($extension, $allowedExtensions)) {
    die('Invalid file type');
}

// Use $safeFilename for storage
```

### Blog Comments

```php
$comment = [
    'author' => Sanitizer::string($_GET['author']),
    'email' => Sanitizer::email($_GET['email']),
    'website' => Sanitizer::url($_GET['website']),
    'content' => Sanitizer::html($_GET['comment'], ['p', 'br', 'strong', 'em', 'a'])
];

if ($comment['email'] === false) {
    $comment['email'] = null; // Email is optional but must be valid if provided
}
```

## Security Best Practices

### 1. Always Sanitize User Input

```php
// ❌ NEVER do this
$id = $_GET['id'];
$query = "SELECT * FROM users WHERE id = $id";

// ✅ DO this
$id = Sanitizer::integer($_GET['id']);
// Then use prepared statements
$stmt = $pdo->prepare("SELECT * FROM users WHERE id = ?");
$stmt->execute([$id]);
```

### 2. Use Prepared Statements

This sanitizer helps prevent XSS and validates input types, but **always use prepared statements** for SQL queries:

```php
$username = Sanitizer::alphanumeric($_GET['username']);

// Use prepared statements
$stmt = $pdo->prepare("SELECT * FROM users WHERE username = ?");
$stmt->execute([$username]);
```

### 3. Validate After Sanitization

```php
$email = Sanitizer::email($_GET['email']);

if ($email === false) {
    // Handle invalid email
    die('Please provide a valid email address');
}
```

### 4. Use Appropriate Methods

Choose the right sanitization method for your data type:

```php
// ❌ Wrong
$age = Sanitizer::string($_GET['age']); // "25abc" becomes "25abc"

// ✅ Correct
$age = Sanitizer::integer($_GET['age']); // "25abc" becomes "25"
```

### 5. Set Defaults

Always provide sensible defaults:

```php
$page = Sanitizer::get('page', 'integer', 1);
$sortOrder = Sanitizer::get('sort', 'string', 'asc');
```

## Common Attack Vectors Prevented

### XSS (Cross-Site Scripting)

```php
// Input: ?name=<script>alert('XSS')</script>
$name = Sanitizer::string($_GET['name']);
// Output: &lt;script&gt;alert(&#039;XSS&#039;)&lt;/script&gt; or script tags removed
```

### SQL Injection

```php
// Input: ?id=1' OR '1'='1
$id = Sanitizer::integer($_GET['id']);
// Output: 1 (non-numeric characters stripped)
```

### Path Traversal

```php
// Input: ?file=../../../etc/passwd
$file = Sanitizer::filename($_GET['file']);
// Output: etcpasswd
```

### HTML Injection

```php
// Input: ?comment=<img src=x onerror=alert('XSS')>
$comment = Sanitizer::html($_GET['comment'], ['p', 'br']);
// Output: (img tag removed)
```

## Testing

Run the example file to see all sanitization methods in action:

```bash
php example.php
```

## Requirements

- PHP 7.0 or higher
- No external dependencies

## Contributing

Contributions are welcome! Please ensure all code follows PHP best practices and includes appropriate security measures.

## License

This project is open source and available under the MIT License.

## Disclaimer

While this sanitizer provides robust input sanitization, it should be used as part of a layered security approach:

1. **Input Sanitization** (this library)
2. **Prepared Statements** (for database queries)
3. **Output Encoding** (when displaying data)
4. **Content Security Policy** (browser-level protection)
5. **Regular Security Audits**

Never rely on input sanitization alone for security.

## Support

For issues, questions, or contributions, please open an issue on the project repository.
