'use strict';
const assert = require('node:assert/strict');
const {formatRate, mergeRows, compareClients} = require('../web/app.js');
assert.equal(formatRate(0), '0 Kbps');
assert.equal(formatRate(800), '0.8 Kbps');
assert.equal(formatRate(1250000), '1.25 Mbps');
assert.equal(formatRate(2500000000), '2.5 Gbps');
assert.equal(formatRate(NaN), '0 Kbps');
const first = mergeRows(new Map(), [{id:'a', history:[[100,200],[300,400]]}], 0, 2, true);
const second = mergeRows(first, [{id:'a', history:[[500,600]]}], 2, 3, false);
assert.deepEqual(second.get('a').history, [[100,200],[300,400],[500,600]]);
const repeated = mergeRows(second, [{id:'a', history:[]}], 3, 3, false);
assert.equal(repeated.get('a').history.length, 3);
const reset = mergeRows(second, [{id:'b', history:[[0,0]]}], 0, 1, true);
assert.equal(reset.has('a'), false);
const many = mergeRows(new Map(), [{id:'a', history:Array.from({length:310}, (_, i)=>[i,0])}], 0, 310, true);
assert.equal(many.get('a').history.length, 300);
assert.deepEqual(many.get('a').history[0], [10,0]);
const overlap = mergeRows(second, [{id:'a',history:[[30,40],[50,60]]}], 1, 3, false);
assert.deepEqual(overlap.get('a').history, [[100,200],[30,40],[50,60]]);
console.log('web: rate formatting and history/reconnect tests passed');

const clients = [
  {id:'l10', name:'laptop10', up:1e12, down:1e12},
  {id:'ip10', name:'192.168.1.10', up:1e9, down:0},
  {id:'b', name:'BRAVO', up:0, down:0},
  {id:'l2', name:'laptop2', up:0, down:0},
  {id:'ip2', name:'192.168.1.2', up:0, down:0},
  {id:'a', name:'alpha', up:1000, down:0}
];
assert.deepEqual([...clients].sort(compareClients).map(c => c.id), ['ip2','ip10','a','b','l2','l10']);
assert.deepEqual(clients.map(c => ({...c, up:1e12-c.up, down:1e12-c.down})).sort(compareClients).map(c => c.id), ['ip2','ip10','a','b','l2','l10']);
assert.deepEqual([{id:'b',name:'SAME'}, {id:'a',name:'same'}].sort(compareClients).map(c => c.id), ['a','b']);
console.log('web: client name/IP order stays stable when rates change');
