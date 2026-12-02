<?php
// A request is read but never printed. MD5 is used only as a cache key.

function classroom_negative($db, string $asset): string
{
    $unrendered = $_GET['name'];
    $db->query('SELECT label FROM example');
    return md5($asset);
}
