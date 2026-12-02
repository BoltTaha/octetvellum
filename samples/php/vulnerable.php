<?php
// Static classroom fixture. These functions are intentionally left uncalled.

function classroom_vulnerable($db): void
{
    $password = 'dummy-classroom-only';
    $passwordHash = md5($password);
    $name = $_GET['name'];
    echo $name;
    print $name;
    $query = 'SELECT label FROM example WHERE label = ' . $name;
    $db->query($query);
}
