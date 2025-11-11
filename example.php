<?php
/**
 * Example Usage of the Sanitizer Class
 *
 * This file demonstrates various ways to sanitize GET variables
 * using the Sanitizer class.
 */

require_once 'Sanitizer.php';

// Example 1: Sanitize individual GET parameters
echo "=== Example 1: Individual Parameter Sanitization ===\n";

// URL: example.php?name=John<script>alert('xss')</script>&age=25&email=test@example.com

$name = Sanitizer::get('name', 'string');
echo "Name: " . $name . "\n";
// Output: Name: JohnalertxssOutput: Name: John (scripts removed)

$age = Sanitizer::get('age', 'integer', 0);
echo "Age: " . $age . "\n";
// Output: Age: 25

$email = Sanitizer::get('email', 'email', 'no-email');
echo "Email: " . $email . "\n";
// Output: Email: test@example.com

echo "\n";

// Example 2: Batch sanitize multiple GET parameters
echo "=== Example 2: Batch Sanitization ===\n";

// URL: example.php?id=123&username=admin&email=user@test.com&active=true

$rules = [
    'id' => 'integer',
    'username' => 'alphanumeric',
    'email' => 'email',
    'active' => 'boolean',
    'bio' => 'string'
];

$sanitized = Sanitizer::sanitizeGet($rules);
print_r($sanitized);
echo "\n";

// Example 3: Sanitize strings with different options
echo "=== Example 3: String Sanitization ===\n";

// Simulate GET variables
$_GET['comment'] = '<b>Hello</b> <script>alert("xss")</script> World!';
$_GET['description'] = '  Some text with   extra spaces  ';

$comment = Sanitizer::string($_GET['comment'], true); // Strip tags
echo "Comment (tags stripped): " . $comment . "\n";
// Output: Comment (tags stripped): Hello World!

$description = Sanitizer::string($_GET['description']);
echo "Description: " . $description . "\n";
// Output: Description: Some text with   extra spaces

echo "\n";

// Example 4: Sanitize HTML (allowing some tags)
echo "=== Example 4: HTML Sanitization ===\n";

$_GET['content'] = '<p>Hello</p><script>alert("xss")</script><strong>Bold text</strong>';

$safeHtml = Sanitizer::html($_GET['content'], ['p', 'strong', 'em']);
echo "Safe HTML: " . $safeHtml . "\n";
// Output: Safe HTML: <p>Hello</p><strong>Bold text</strong>

echo "\n";

// Example 5: Sanitize integers with range
echo "=== Example 5: Integer Range Sanitization ===\n";

$_GET['page'] = '150';
$_GET['limit'] = '5';

$page = Sanitizer::integerRange($_GET['page'], 1, 100, 1);
echo "Page (limited to 1-100): " . $page . "\n";
// Output: Page (limited to 1-100): 100

$limit = Sanitizer::integerRange($_GET['limit'], 10, 100, 10);
echo "Limit (min 10, max 100): " . $limit . "\n";
// Output: Limit (min 10, max 100): 10

echo "\n";

// Example 6: Sanitize URLs
echo "=== Example 6: URL Sanitization ===\n";

$_GET['website'] = 'https://example.com/page?id=123';
$_GET['bad_url'] = 'javascript:alert("xss")';

$website = Sanitizer::url($_GET['website']);
echo "Valid URL: " . ($website !== false ? $website : 'Invalid') . "\n";
// Output: Valid URL: https://example.com/page?id=123

$badUrl = Sanitizer::url($_GET['bad_url']);
echo "Bad URL: " . ($badUrl !== false ? $badUrl : 'Invalid') . "\n";
// Output: Bad URL: Invalid

echo "\n";

// Example 7: Sanitize arrays
echo "=== Example 7: Array Sanitization ===\n";

$_GET['tags'] = ['<script>tag1</script>', 'tag2', 'tag3<b>bold</b>'];

$tags = Sanitizer::array($_GET['tags'], function($item) {
    return Sanitizer::string($item);
});

print_r($tags);
// Output: Array with sanitized strings

echo "\n";

// Example 8: Sanitize filenames
echo "=== Example 8: Filename Sanitization ===\n";

$_GET['file'] = '../../../etc/passwd';
$_GET['upload'] = 'my file (1).jpg';

$file = Sanitizer::filename($_GET['file']);
echo "Sanitized filename: " . $file . "\n";
// Output: Sanitized filename: etcpasswd

$upload = Sanitizer::filename($_GET['upload']);
echo "Sanitized upload: " . $upload . "\n";
// Output: Sanitized upload: my_file__1_.jpg

echo "\n";

// Example 9: Sanitize alphanumeric strings
echo "=== Example 9: Alphanumeric Sanitization ===\n";

$_GET['username'] = 'user@123!#$';
$_GET['title'] = 'My Title 2024';

$username = Sanitizer::alphanumeric($_GET['username']);
echo "Username: " . $username . "\n";
// Output: Username: user123

$title = Sanitizer::alphanumeric($_GET['title'], true); // Allow spaces
echo "Title: " . $title . "\n";
// Output: Title: My Title 2024

echo "\n";

// Example 10: Real-world use case - Search functionality
echo "=== Example 10: Real-World Search Example ===\n";

$_GET['q'] = 'laptop 15%';
$_GET['category'] = '3';
$_GET['sort'] = 'price_asc';
$_GET['min_price'] = '100.50';
$_GET['max_price'] = '999.99';

$search = [
    'query' => Sanitizer::string($_GET['q'] ?? ''),
    'category' => Sanitizer::integer($_GET['category'] ?? 0),
    'sort' => Sanitizer::alphanumeric($_GET['sort'] ?? 'relevance', false),
    'min_price' => Sanitizer::float($_GET['min_price'] ?? 0),
    'max_price' => Sanitizer::float($_GET['max_price'] ?? 0)
];

echo "Search parameters:\n";
print_r($search);

echo "\n=== Examples Complete ===\n";
