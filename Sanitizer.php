<?php
/**
 * Sanitizer Class
 *
 * A comprehensive PHP class for sanitizing GET variables and user input
 * to prevent XSS, SQL injection, and other security vulnerabilities.
 *
 * @author Claude
 * @version 1.0.0
 */

class Sanitizer
{
    /**
     * Sanitize a string to prevent XSS attacks
     *
     * @param string $input The input string to sanitize
     * @param bool $stripTags Whether to strip HTML tags (default: true)
     * @return string The sanitized string
     */
    public static function string($input, $stripTags = true)
    {
        if ($input === null || $input === '') {
            return '';
        }

        // Convert to string if not already
        $input = (string) $input;

        // Remove null bytes
        $input = str_replace(chr(0), '', $input);

        // Strip tags if requested
        if ($stripTags) {
            $input = strip_tags($input);
        }

        // Convert special characters to HTML entities
        $input = htmlspecialchars($input, ENT_QUOTES | ENT_HTML5, 'UTF-8');

        // Trim whitespace
        $input = trim($input);

        return $input;
    }

    /**
     * Sanitize an integer value
     *
     * @param mixed $input The input to sanitize
     * @return int The sanitized integer (0 if invalid)
     */
    public static function integer($input)
    {
        return filter_var($input, FILTER_SANITIZE_NUMBER_INT);
    }

    /**
     * Validate and sanitize an integer within a range
     *
     * @param mixed $input The input to sanitize
     * @param int $min Minimum allowed value
     * @param int $max Maximum allowed value
     * @param int $default Default value if invalid
     * @return int The sanitized integer
     */
    public static function integerRange($input, $min = null, $max = null, $default = 0)
    {
        $value = filter_var($input, FILTER_VALIDATE_INT);

        if ($value === false) {
            return $default;
        }

        if ($min !== null && $value < $min) {
            return $min;
        }

        if ($max !== null && $value > $max) {
            return $max;
        }

        return $value;
    }

    /**
     * Sanitize a float/decimal value
     *
     * @param mixed $input The input to sanitize
     * @return float The sanitized float (0.0 if invalid)
     */
    public static function float($input)
    {
        $value = filter_var($input, FILTER_SANITIZE_NUMBER_FLOAT, FILTER_FLAG_ALLOW_FRACTION);
        return (float) $value;
    }

    /**
     * Validate and sanitize an email address
     *
     * @param string $input The email to sanitize
     * @return string|false The sanitized email or false if invalid
     */
    public static function email($input)
    {
        $email = filter_var($input, FILTER_SANITIZE_EMAIL);

        // Validate the sanitized email
        if (filter_var($email, FILTER_VALIDATE_EMAIL)) {
            return $email;
        }

        return false;
    }

    /**
     * Validate and sanitize a URL
     *
     * @param string $input The URL to sanitize
     * @return string|false The sanitized URL or false if invalid
     */
    public static function url($input)
    {
        $url = filter_var($input, FILTER_SANITIZE_URL);

        // Validate the sanitized URL
        if (filter_var($url, FILTER_VALIDATE_URL)) {
            return $url;
        }

        return false;
    }

    /**
     * Sanitize an array of values
     *
     * @param array $input The array to sanitize
     * @param callable $callback The sanitization function to apply to each element
     * @return array The sanitized array
     */
    public static function array($input, $callback = null)
    {
        if (!is_array($input)) {
            return [];
        }

        if ($callback === null) {
            $callback = [self::class, 'string'];
        }

        return array_map($callback, $input);
    }

    /**
     * Sanitize HTML content (allows some safe tags)
     *
     * @param string $input The HTML to sanitize
     * @param array $allowedTags Array of allowed tags (default: p, br, strong, em, u)
     * @return string The sanitized HTML
     */
    public static function html($input, $allowedTags = ['p', 'br', 'strong', 'em', 'u', 'a'])
    {
        if ($input === null || $input === '') {
            return '';
        }

        // Build allowed tags string
        $allowed = '<' . implode('><', $allowedTags) . '>';

        // Strip tags except allowed ones
        $input = strip_tags($input, $allowed);

        // Additional protection against attributes in allowed tags
        // This removes potentially dangerous attributes while keeping safe ones
        $input = preg_replace_callback(
            '/<(\w+)([^>]*)>/i',
            function($matches) {
                $tag = $matches[1];
                $attrs = $matches[2];

                // For anchor tags, only allow href attribute
                if (strtolower($tag) === 'a' && preg_match('/href=["\']([^"\']*)["\']/', $attrs, $hrefMatch)) {
                    $href = self::url($hrefMatch[1]);
                    if ($href !== false) {
                        return "<{$tag} href=\"{$href}\" rel=\"noopener noreferrer\">";
                    }
                    return '';
                }

                // For other tags, remove all attributes
                return "<{$tag}>";
            },
            $input
        );

        return $input;
    }

    /**
     * Sanitize input for use in SQL LIKE clauses
     * Note: This does NOT prevent SQL injection - always use prepared statements!
     * This only escapes LIKE wildcards.
     *
     * @param string $input The input to sanitize
     * @return string The sanitized string
     */
    public static function sqlLike($input)
    {
        $input = self::string($input);

        // Escape LIKE wildcards
        $input = str_replace(['\\', '%', '_'], ['\\\\', '\\%', '\\_'], $input);

        return $input;
    }

    /**
     * Sanitize a filename
     *
     * @param string $input The filename to sanitize
     * @return string The sanitized filename
     */
    public static function filename($input)
    {
        // Remove null bytes
        $input = str_replace(chr(0), '', $input);

        // Remove path traversal attempts
        $input = str_replace(['../', '..\\', '../', '..'], '', $input);

        // Remove special characters except dots, dashes, and underscores
        $input = preg_replace('/[^a-zA-Z0-9._-]/', '_', $input);

        // Remove leading dots
        $input = ltrim($input, '.');

        // Limit length
        if (strlen($input) > 255) {
            $input = substr($input, 0, 255);
        }

        return $input;
    }

    /**
     * Sanitize a boolean value
     *
     * @param mixed $input The input to sanitize
     * @return bool The boolean value
     */
    public static function boolean($input)
    {
        return filter_var($input, FILTER_VALIDATE_BOOLEAN);
    }

    /**
     * Sanitize an alphanumeric string
     *
     * @param string $input The input to sanitize
     * @param bool $allowSpaces Whether to allow spaces (default: false)
     * @return string The sanitized string
     */
    public static function alphanumeric($input, $allowSpaces = false)
    {
        if ($allowSpaces) {
            return preg_replace('/[^a-zA-Z0-9\s]/', '', $input);
        }

        return preg_replace('/[^a-zA-Z0-9]/', '', $input);
    }

    /**
     * Sanitize all GET variables at once
     *
     * @param array $rules Array of rules where key is GET parameter name and value is sanitization method
     *                     Example: ['id' => 'integer', 'email' => 'email', 'name' => 'string']
     * @return array Sanitized GET parameters
     */
    public static function sanitizeGet(array $rules)
    {
        $sanitized = [];

        foreach ($rules as $param => $method) {
            if (!isset($_GET[$param])) {
                continue;
            }

            $value = $_GET[$param];

            // Handle array of sanitization options
            if (is_array($method)) {
                $methodName = $method[0];
                $options = array_slice($method, 1);

                if (method_exists(self::class, $methodName)) {
                    $sanitized[$param] = call_user_func_array([self::class, $methodName], array_merge([$value], $options));
                }
            } else {
                // Simple method name
                if (method_exists(self::class, $method)) {
                    $sanitized[$param] = self::$method($value);
                } else {
                    // Default to string sanitization
                    $sanitized[$param] = self::string($value);
                }
            }
        }

        return $sanitized;
    }

    /**
     * Get a sanitized GET parameter with a default value
     *
     * @param string $key The GET parameter key
     * @param string $method The sanitization method to use
     * @param mixed $default Default value if parameter doesn't exist
     * @return mixed The sanitized value or default
     */
    public static function get($key, $method = 'string', $default = null)
    {
        if (!isset($_GET[$key])) {
            return $default;
        }

        if (method_exists(self::class, $method)) {
            return self::$method($_GET[$key]);
        }

        return self::string($_GET[$key]);
    }
}
