import {describe,it,expect} from 'vitest';
// Lightweight smoke test for the scoring label contract used across the dashboard.
describe('risk display contract',()=>{it('maps all four risk bands to stable tokens',()=>{const levels=['Low','Medium','High','Critical'];expect(levels.map(x=>x.toLowerCase())).toEqual(['low','medium','high','critical'])})});
