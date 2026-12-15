/**
 * Minimal QR code encoder (ISO/IEC 18004): byte mode, error correction
 * level M, versions 1-40. Used to show the two-factor setup key as a QR
 * code without sending the secret to any third-party service.
 */

// Error correction codewords per block and number of blocks, level M, index = version.
const ECC_PER_BLOCK = [ -1, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26, 26, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28 ];
const NUM_BLOCKS = [ -1, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16, 17, 17, 18, 20, 21, 23, 25, 26, 28, 29, 31, 33, 35, 37, 38, 40, 43, 45, 47, 49 ];
const FORMAT_BITS_M = 0;

/** Array read that satisfies noUncheckedIndexedAccess; indexes are always in range here. */
function at( a: readonly number[], i: number ): number {
	return a[ i ] ?? 0;
}

function rawDataModules( ver: number ): number {
	let result = ( ( 16 * ver ) + 128 ) * ver + 64;
	if ( ver >= 2 ) {
		const numAlign = Math.floor( ver / 7 ) + 2;
		result -= ( ( 25 * numAlign ) - 10 ) * numAlign - 55;
		if ( ver >= 7 ) {
			result -= 36;
		}
	}
	return result;
}

function dataCodewords( ver: number ): number {
	return Math.floor( rawDataModules( ver ) / 8 ) - ( at( ECC_PER_BLOCK, ver ) * at( NUM_BLOCKS, ver ) );
}

function gfMul( x: number, y: number ): number {
	let z = 0;
	for ( let i = 7; i >= 0; i-- ) {
		z = ( z << 1 ) ^ ( ( z >>> 7 ) * 0x11d );
		z ^= ( ( y >>> i ) & 1 ) * x;
	}
	return z & 0xff;
}

function rsDivisor( degree: number ): number[] {
	const result = new Array< number >( degree ).fill( 0 );
	result[ degree - 1 ] = 1;
	let root = 1;
	for ( let i = 0; i < degree; i++ ) {
		for ( let j = 0; j < degree; j++ ) {
			result[ j ] = gfMul( at( result, j ), root ) ^ ( j + 1 < degree ? at( result, j + 1 ) : 0 );
		}
		root = gfMul( root, 0x02 );
	}
	return result;
}

function rsRemainder( data: number[], divisor: number[] ): number[] {
	const result = new Array< number >( divisor.length ).fill( 0 );
	for ( const b of data ) {
		const factor = b ^ ( result.shift() ?? 0 );
		result.push( 0 );
		divisor.forEach( ( coef, i ) => {
			result[ i ] = at( result, i ) ^ gfMul( coef, factor );
		} );
	}
	return result;
}

function alignmentPositions( ver: number, size: number ): number[] {
	if ( ver === 1 ) {
		return [];
	}
	const numAlign = Math.floor( ver / 7 ) + 2;
	const step = ver === 32 ? 26 : Math.ceil( ( ( ver * 4 ) + 4 ) / ( ( numAlign * 2 ) - 2 ) ) * 2;
	const result = [ 6 ];
	for ( let pos = size - 7; result.length < numAlign; pos -= step ) {
		result.splice( 1, 0, pos );
	}
	return result;
}

class Grid {
	readonly size: number;
	readonly modules: boolean[][];
	readonly isFunction: boolean[][];

	constructor( size: number ) {
		this.size = size;
		this.modules = Array.from( { length: size }, () => new Array< boolean >( size ).fill( false ) );
		this.isFunction = Array.from( { length: size }, () => new Array< boolean >( size ).fill( false ) );
	}

	get( x: number, y: number ): boolean {
		return this.modules[ y ]?.[ x ] ?? false;
	}

	set( x: number, y: number, dark: boolean ): void {
		const row = this.modules[ y ];
		if ( row ) {
			row[ x ] = dark;
		}
	}

	fn( x: number, y: number ): boolean {
		return this.isFunction[ y ]?.[ x ] ?? false;
	}

	setFn( x: number, y: number, dark: boolean ): void {
		this.set( x, y, dark );
		const row = this.isFunction[ y ];
		if ( row ) {
			row[ x ] = true;
		}
	}
}

function drawFunctionPatterns( g: Grid, ver: number ): void {
	const size = g.size;
	for ( let i = 0; i < size; i++ ) {
		g.setFn( 6, i, i % 2 === 0 );
		g.setFn( i, 6, i % 2 === 0 );
	}
	const finder = ( cx: number, cy: number ) => {
		for ( let dy = -4; dy <= 4; dy++ ) {
			for ( let dx = -4; dx <= 4; dx++ ) {
				const dist = Math.max( Math.abs( dx ), Math.abs( dy ) );
				const x = cx + dx;
				const y = cy + dy;
				if ( x >= 0 && x < size && y >= 0 && y < size ) {
					g.setFn( x, y, dist !== 2 && dist !== 4 );
				}
			}
		}
	};
	finder( 3, 3 );
	finder( size - 4, 3 );
	finder( 3, size - 4 );

	const pos = alignmentPositions( ver, size );
	const last = pos.length - 1;
	pos.forEach( ( px, i ) => {
		pos.forEach( ( py, j ) => {
			if ( ( i === 0 && j === 0 ) || ( i === 0 && j === last ) || ( i === last && j === 0 ) ) {
				return;
			}
			for ( let dy = -2; dy <= 2; dy++ ) {
				for ( let dx = -2; dx <= 2; dx++ ) {
					g.setFn( px + dx, py + dy, Math.max( Math.abs( dx ), Math.abs( dy ) ) !== 1 );
				}
			}
		} );
	} );

	drawFormatBits( g, 0 );

	if ( ver >= 7 ) {
		let rem = ver;
		for ( let i = 0; i < 12; i++ ) {
			rem = ( rem << 1 ) ^ ( ( rem >>> 11 ) * 0x1f25 );
		}
		const bits = ( ver << 12 ) | rem;
		for ( let i = 0; i < 18; i++ ) {
			const bit = ( ( bits >>> i ) & 1 ) !== 0;
			const a = size - 11 + ( i % 3 );
			const b = Math.floor( i / 3 );
			g.setFn( a, b, bit );
			g.setFn( b, a, bit );
		}
	}
}

function drawFormatBits( g: Grid, mask: number ): void {
	const data = ( FORMAT_BITS_M << 3 ) | mask;
	let rem = data;
	for ( let i = 0; i < 10; i++ ) {
		rem = ( rem << 1 ) ^ ( ( rem >>> 9 ) * 0x537 );
	}
	const bits = ( ( data << 10 ) | rem ) ^ 0x5412;
	const bit = ( i: number ) => ( ( bits >>> i ) & 1 ) !== 0;
	const size = g.size;
	for ( let i = 0; i <= 5; i++ ) {
		g.setFn( 8, i, bit( i ) );
	}
	g.setFn( 8, 7, bit( 6 ) );
	g.setFn( 8, 8, bit( 7 ) );
	g.setFn( 7, 8, bit( 8 ) );
	for ( let i = 9; i < 15; i++ ) {
		g.setFn( 14 - i, 8, bit( i ) );
	}
	for ( let i = 0; i < 8; i++ ) {
		g.setFn( size - 1 - i, 8, bit( i ) );
	}
	for ( let i = 8; i < 15; i++ ) {
		g.setFn( 8, size - 15 + i, bit( i ) );
	}
	g.setFn( 8, size - 8, true );
}

function encodeData( bytes: Uint8Array, ver: number ): number[] {
	const bits: number[] = [];
	const push = ( value: number, len: number ) => {
		for ( let i = len - 1; i >= 0; i-- ) {
			bits.push( ( value >>> i ) & 1 );
		}
	};
	push( 0b0100, 4 );
	push( bytes.length, ver <= 9 ? 8 : 16 );
	bytes.forEach( ( b ) => push( b, 8 ) );
	const capacity = dataCodewords( ver ) * 8;
	push( 0, Math.min( 4, capacity - bits.length ) );
	push( 0, ( 8 - ( bits.length % 8 ) ) % 8 );
	for ( let pad = 0xec; bits.length < capacity; pad ^= 0xec ^ 0x11 ) {
		push( pad, 8 );
	}
	const out: number[] = [];
	for ( let i = 0; i < bits.length; i += 8 ) {
		let byte = 0;
		for ( let j = 0; j < 8; j++ ) {
			byte = ( byte << 1 ) | at( bits, i + j );
		}
		out.push( byte );
	}
	return out;
}

function addEcc( data: number[], ver: number ): number[] {
	const numBlocks = at( NUM_BLOCKS, ver );
	const eccLen = at( ECC_PER_BLOCK, ver );
	const raw = Math.floor( rawDataModules( ver ) / 8 );
	const numShort = numBlocks - ( raw % numBlocks );
	const shortLen = Math.floor( raw / numBlocks );
	const divisor = rsDivisor( eccLen );
	const blocks: number[][] = [];
	for ( let i = 0, k = 0; i < numBlocks; i++ ) {
		const len = shortLen - eccLen + ( i < numShort ? 0 : 1 );
		const dat = data.slice( k, k + len );
		k += len;
		const ecc = rsRemainder( dat, divisor );
		if ( i < numShort ) {
			dat.push( 0 );
		}
		blocks.push( dat.concat( ecc ) );
	}
	const result: number[] = [];
	const blockLen = blocks[ 0 ]?.length ?? 0;
	for ( let i = 0; i < blockLen; i++ ) {
		blocks.forEach( ( block, j ) => {
			if ( i !== shortLen - eccLen || j >= numShort ) {
				result.push( at( block, i ) );
			}
		} );
	}
	return result;
}

function drawCodewords( g: Grid, data: number[] ): void {
	const size = g.size;
	let i = 0;
	for ( let right = size - 1; right >= 1; right -= 2 ) {
		if ( right === 6 ) {
			right = 5;
		}
		for ( let vert = 0; vert < size; vert++ ) {
			for ( let j = 0; j < 2; j++ ) {
				const x = right - j;
				const upward = ( ( right + 1 ) & 2 ) === 0;
				const y = upward ? size - 1 - vert : vert;
				if ( ! g.fn( x, y ) && i < data.length * 8 ) {
					g.set( x, y, ( ( at( data, i >>> 3 ) >>> ( 7 - ( i & 7 ) ) ) & 1 ) !== 0 );
					i++;
				}
			}
		}
	}
}

function maskBit( mask: number, x: number, y: number ): boolean {
	switch ( mask ) {
		case 0:
			return ( x + y ) % 2 === 0;
		case 1:
			return y % 2 === 0;
		case 2:
			return x % 3 === 0;
		case 3:
			return ( x + y ) % 3 === 0;
		case 4:
			return ( Math.floor( x / 3 ) + Math.floor( y / 2 ) ) % 2 === 0;
		case 5:
			return ( ( x * y ) % 2 ) + ( ( x * y ) % 3 ) === 0;
		case 6:
			return ( ( ( x * y ) % 2 ) + ( ( x * y ) % 3 ) ) % 2 === 0;
		default:
			return ( ( ( x + y ) % 2 ) + ( ( x * y ) % 3 ) ) % 2 === 0;
	}
}

function applyMask( g: Grid, mask: number ): void {
	for ( let y = 0; y < g.size; y++ ) {
		for ( let x = 0; x < g.size; x++ ) {
			if ( ! g.fn( x, y ) && maskBit( mask, x, y ) ) {
				g.set( x, y, ! g.get( x, y ) );
			}
		}
	}
}

/** Penalty score from the standard's four rules; lower reads better. */
function penalty( g: Grid ): number {
	const size = g.size;
	const m = ( y: number, x: number ) => g.get( x, y );
	let score = 0;
	const line = ( get: ( i: number ) => boolean ) => {
		let run = 1;
		for ( let i = 1; i <= size; i++ ) {
			if ( i < size && get( i ) === get( i - 1 ) ) {
				run++;
				continue;
			}
			if ( run >= 5 ) {
				score += run - 2;
			}
			run = 1;
		}
		// Finder-like pattern 1:1:3:1:1 with four light modules on one side.
		for ( let i = 0; i + 11 <= size; i++ ) {
			const p = [ 1, 0, 1, 1, 1, 0, 1 ];
			const matchCore = p.every( ( v, k ) => get( i + k + 4 ) === ( v === 1 ) ) && [ 0, 1, 2, 3 ].every( ( k ) => ! get( i + k ) );
			const matchCore2 = p.every( ( v, k ) => get( i + k ) === ( v === 1 ) ) && [ 7, 8, 9, 10 ].every( ( k ) => ! get( i + k ) );
			if ( matchCore || matchCore2 ) {
				score += 40;
			}
		}
	};
	for ( let y = 0; y < size; y++ ) {
		line( ( i ) => m( y, i ) );
	}
	for ( let x = 0; x < size; x++ ) {
		line( ( i ) => m( i, x ) );
	}
	let dark = 0;
	for ( let y = 0; y < size; y++ ) {
		for ( let x = 0; x < size; x++ ) {
			if ( m( y, x ) ) {
				dark++;
			}
			if ( x + 1 < size && y + 1 < size ) {
				const c = m( y, x );
				if ( c === m( y, x + 1 ) && c === m( y + 1, x ) && c === m( y + 1, x + 1 ) ) {
					score += 3;
				}
			}
		}
	}
	const total = size * size;
	score += ( Math.ceil( Math.abs( ( dark * 20 ) - ( total * 10 ) ) / total ) - 1 ) * 10;
	return score;
}

/**
 * Encode text as a QR code. Returns rows of modules (true = dark),
 * without the quiet zone.
 */
export function qrMatrix( text: string ): boolean[][] {
	const bytes = new TextEncoder().encode( text );
	let ver = 1;
	while ( 4 + ( ver <= 9 ? 8 : 16 ) + ( bytes.length * 8 ) > dataCodewords( ver ) * 8 ) {
		ver++;
		if ( ver > 40 ) {
			throw new Error( 'Text too long for a QR code.' );
		}
	}
	const size = ( ver * 4 ) + 17;
	const codewords = addEcc( encodeData( bytes, ver ), ver );

	let best: boolean[][] | null = null;
	let bestScore = Infinity;
	for ( let mask = 0; mask < 8; mask++ ) {
		const g = new Grid( size );
		drawFunctionPatterns( g, ver );
		drawCodewords( g, codewords );
		applyMask( g, mask );
		drawFormatBits( g, mask );
		const score = penalty( g );
		if ( score < bestScore ) {
			bestScore = score;
			best = g.modules;
		}
	}
	return best as boolean[][];
}

/** SVG path data for the dark modules, offset by a quiet zone. */
export function qrPath( matrix: boolean[][], quiet = 4 ): string {
	let d = '';
	matrix.forEach( ( row, y ) => {
		row.forEach( ( dark, x ) => {
			if ( dark ) {
				d += `M${ x + quiet } ${ y + quiet }h1v1h-1z`;
			}
		} );
	} );
	return d;
}
