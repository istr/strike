package rows

#Row: {
	x!: string & !=""
	y?: string & !=""
}

rows: [string]: #Row
rows: {
	a: {x: "set"}
	b: {y: "set"}
}
