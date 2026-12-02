<?php
// Static classroom fixture. This function is intentionally left uncalled.

function classroom_corrected($db): void
{
    $password = getenv('CLASSROOM_PASSWORD');
    $passwordHash = password_hash($password, PASSWORD_DEFAULT);
    $name = $_GET['name'];
    echo htmlspecialchars($name, ENT_QUOTES, 'UTF-8');
    $statement = $db->prepare('SELECT label FROM example WHERE label = ?');
    $statement->execute([$name]);
}
