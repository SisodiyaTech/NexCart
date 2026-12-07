class ApiResponse {
  constructor(statusCode, data, message = "Success") {
    this.statusCode = statusCode;
    this.success = statusCode < 400;
    this.message = message;
    this.data = data;
  }
}

export default ApiResponse;

// const getProducts = async (req, res) => {
//   const products = [];

//   return res
//     .status(200)
//     .json(
//       new ApiResponse(
//         200,
//         products,
//         "Products fetched successfully"
//       )
//     );
// };
